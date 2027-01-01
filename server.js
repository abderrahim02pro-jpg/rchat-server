'use strict';

const http = require('node:http');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { URL } = require('node:url');
const { DatabaseSync } = require('node:sqlite');
const { WebSocketServer, WebSocket } = require('ws');

const PORT = parseInt(process.env.PORT || '3000', 10);
const HOST = process.env.HOST || '0.0.0.0';
const DATA_DIR = path.resolve(process.env.DATA_DIR || path.join(__dirname, 'data'));
const MEDIA_DIR = path.join(DATA_DIR, 'media');
const DOWNLOADS_DIR = path.resolve(process.env.DOWNLOADS_DIR || path.join(__dirname, 'downloads'));
const VERSION_FILE = path.resolve(process.env.VERSION_FILE || path.join(__dirname, 'version.json'));
const MAX_BODY_BYTES = 128 * 1024;
const MAX_MEDIA_BYTES = 8 * 1024 * 1024; // 8 MB
const TOKEN_TTL_MS = 1000 * 60 * 60 * 24 * 90; // 90 days

fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(MEDIA_DIR, { recursive: true });
fs.mkdirSync(DOWNLOADS_DIR, { recursive: true });

// ---------------------------------------------------------------------------
// Database setup (Node 22 built-in SQLite)
// ---------------------------------------------------------------------------
const db = new DatabaseSync(path.join(DATA_DIR, 'rchat.db'));
db.exec('PRAGMA journal_mode = WAL;');
db.exec('PRAGMA foreign_keys = ON;');
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    salt TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    last_seen INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS tokens (
    token TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    client_msg_id TEXT,
    sender_id INTEGER NOT NULL,
    recipient_id INTEGER NOT NULL,
    body TEXT NOT NULL,
    msg_type TEXT NOT NULL DEFAULT 'text',
    media_url TEXT,
    media_duration INTEGER DEFAULT 0,
    created_at INTEGER NOT NULL,
    delivered_at INTEGER,
    read_at INTEGER,
    UNIQUE(sender_id, client_msg_id),
    FOREIGN KEY (sender_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (recipient_id) REFERENCES users(id) ON DELETE CASCADE
  );

  CREATE INDEX IF NOT EXISTS idx_messages_pair_time
    ON messages(sender_id, recipient_id, created_at);
  CREATE INDEX IF NOT EXISTS idx_messages_recipient_unread
    ON messages(recipient_id, read_at);
  CREATE INDEX IF NOT EXISTS idx_tokens_user
    ON tokens(user_id);
`);

// Prepared statements
const stmt = {
  getUserByUsername: db.prepare('SELECT id, username, password_hash, salt, created_at, last_seen FROM users WHERE username = ?'),
  getUserById: db.prepare('SELECT id, username, created_at, last_seen FROM users WHERE id = ?'),
  insertUser: db.prepare('INSERT INTO users (username, password_hash, salt, created_at, last_seen) VALUES (?, ?, ?, ?, ?)'),
  updateLastSeen: db.prepare('UPDATE users SET last_seen = ? WHERE id = ?'),
  insertToken: db.prepare('INSERT INTO tokens (token, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)'),
  getToken: db.prepare('SELECT t.token, t.expires_at, u.id, u.username, u.created_at, u.last_seen FROM tokens t JOIN users u ON u.id = t.user_id WHERE t.token = ?'),
  deleteToken: db.prepare('DELETE FROM tokens WHERE token = ?'),
  cleanupExpiredTokens: db.prepare('DELETE FROM tokens WHERE expires_at < ?'),
  searchUsers: db.prepare('SELECT id, username, last_seen FROM users WHERE id != ? AND username LIKE ? ORDER BY last_seen DESC, username ASC LIMIT 50'),
  listUsers: db.prepare('SELECT id, username, last_seen FROM users WHERE id != ? ORDER BY last_seen DESC, username ASC LIMIT 50'),
  insertMessage: db.prepare('INSERT INTO messages (client_msg_id, sender_id, recipient_id, body, msg_type, media_url, media_duration, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'),
  getMessageByClientId: db.prepare('SELECT * FROM messages WHERE sender_id = ? AND client_msg_id = ?'),
  getMessageById: db.prepare('SELECT * FROM messages WHERE id = ?'),
  markDelivered: db.prepare('UPDATE messages SET delivered_at = ? WHERE id = ? AND recipient_id = ? AND delivered_at IS NULL'),
  markReadByPair: db.prepare('UPDATE messages SET read_at = ?, delivered_at = COALESCE(delivered_at, ?) WHERE recipient_id = ? AND sender_id = ? AND read_at IS NULL'),
  getPendingMessages: db.prepare(`
    SELECT m.*, u.username AS sender_username
    FROM messages m
    JOIN users u ON u.id = m.sender_id
    WHERE m.recipient_id = ? AND m.read_at IS NULL
    ORDER BY m.created_at ASC
    LIMIT 100
  `),
  getMessagesBefore: db.prepare(`
    SELECT * FROM messages
    WHERE ((sender_id = ? AND recipient_id = ?) OR (sender_id = ? AND recipient_id = ?))
      AND created_at < ?
    ORDER BY created_at DESC, id DESC
    LIMIT ?
  `),
  getMessagesAfter: db.prepare(`
    SELECT * FROM messages
    WHERE ((sender_id = ? AND recipient_id = ?) OR (sender_id = ? AND recipient_id = ?))
      AND created_at >= ?
    ORDER BY created_at ASC, id ASC
    LIMIT ?
  `),
  getLatestMessages: db.prepare(`
    SELECT * FROM messages
    WHERE (sender_id = ? AND recipient_id = ?) OR (sender_id = ? AND recipient_id = ?)
    ORDER BY created_at DESC, id DESC
    LIMIT ?
  `),
  getConversations: db.prepare(`
    SELECT
      peer.id AS peer_id,
      peer.username AS peer_username,
      peer.last_seen AS peer_last_seen,
      m.id AS last_msg_id,
      m.sender_id AS last_msg_sender_id,
      m.body AS last_msg_body,
      m.created_at AS last_msg_created_at,
      m.delivered_at AS last_msg_delivered_at,
      m.read_at AS last_msg_read_at,
      (
        SELECT COUNT(*) FROM messages u
        WHERE u.sender_id = peer.id AND u.recipient_id = ? AND u.read_at IS NULL
      ) AS unread_count
    FROM (
      SELECT
        CASE WHEN sender_id = ? THEN recipient_id ELSE sender_id END AS other_id,
        MAX(id) AS max_id
      FROM messages
      WHERE sender_id = ? OR recipient_id = ?
      GROUP BY other_id
    ) latest
    JOIN messages m ON m.id = latest.max_id
    JOIN users peer ON peer.id = latest.other_id
    ORDER BY m.created_at DESC, m.id DESC
  `),
};

// ---------------------------------------------------------------------------
// Security & formatting helpers
// ---------------------------------------------------------------------------
function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return { hash, salt };
}

function verifyPassword(password, salt, expectedHashHex) {
  const computed = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(expectedHashHex, 'hex');
  if (computed.length !== expected.length) return false;
  return crypto.timingSafeEqual(computed, expected);
}

function isValidUsername(username) {
  if (typeof username !== 'string') return false;
  const trimmed = username.trim();
  if (trimmed.length < 3 || trimmed.length > 24) return false;
  // Supports Arabic letters, Latin letters, digits, underscore, dot, dash (no spaces)
  return /^[\p{L}\p{N}_.-]+$/u.test(trimmed);
}

function generateToken() {
  return crypto.randomBytes(32).toString('hex');
}

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
  });
  res.end(body);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        req.destroy();
        reject(Object.assign(new Error('Payload too large'), { statusCode: 413 }));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (chunks.length === 0) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        reject(Object.assign(new Error('Invalid JSON'), { statusCode: 400 }));
      }
    });
    req.on('error', reject);
  });
}

function getAuthToken(req, urlObj) {
  const auth = req.headers.authorization;
  if (auth && auth.startsWith('Bearer ')) {
    return auth.slice(7).trim();
  }
  const qToken = urlObj ? urlObj.searchParams.get('token') : null;
  if (qToken) return qToken.trim();
  return null;
}

function authenticateToken(token) {
  if (!token || token.length < 16) return null;
  const row = stmt.getToken.get(token);
  if (!row) return null;
  if (row.expires_at < Date.now()) {
    stmt.deleteToken.run(token);
    return null;
  }
  return {
    token: row.token,
    id: row.id,
    username: row.username,
    createdAt: row.created_at,
    lastSeen: row.last_seen,
  };
}

function serializeMessage(m, senderUsername = null) {
  const out = {
    id: m.id,
    clientMsgId: m.client_msg_id || null,
    senderId: m.sender_id,
    recipientId: m.recipient_id,
    body: m.body,
    msgType: m.msg_type || 'text',
    mediaUrl: m.media_url || null,
    mediaDuration: m.media_duration || 0,
    createdAt: m.created_at,
    deliveredAt: m.delivered_at || null,
    readAt: m.read_at || null,
  };
  if (senderUsername) out.senderUsername = senderUsername;
  return out;
}

function sha256File(filePath) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash('sha256');
    const stream = fs.createReadStream(filePath);
    stream.on('data', (d) => hash.update(d));
    stream.on('end', () => resolve(hash.digest('hex')));
    stream.on('error', reject);
  });
}

// ---------------------------------------------------------------------------
// In-memory WebSocket connection registry & presence
// ---------------------------------------------------------------------------
const socketsByUser = new Map(); // userId -> Set<WebSocket>

function isUserOnline(userId) {
  const set = socketsByUser.get(userId);
  if (!set) return false;
  for (const ws of set) {
    if (ws.readyState === WebSocket.OPEN) return true;
  }
  return false;
}

function sendToUser(userId, event) {
  const set = socketsByUser.get(userId);
  if (!set || set.size === 0) return false;
  const payload = JSON.stringify(event);
  let delivered = false;
  for (const ws of set) {
    if (ws.readyState === WebSocket.OPEN) {
      try {
        ws.send(payload);
        delivered = true;
      } catch {
        // Ignore single broken socket
      }
    }
  }
  return delivered;
}

function broadcastPresence(userId, username, online, lastSeen) {
  const event = JSON.stringify({
    type: 'presence:update',
    userId,
    username,
    online,
    lastSeen,
  });
  for (const [otherId, set] of socketsByUser.entries()) {
    if (otherId === userId) continue;
    for (const ws of set) {
      if (ws.readyState === WebSocket.OPEN) {
        try {
          ws.send(event);
        } catch {
          // Ignore
        }
      }
    }
  }
}

function createAndDeliverMessage(senderUser, recipientId, rawBody, clientMsgId, msgType = 'text', mediaUrl = null, mediaDuration = 0) {
  const safeType = (msgType === 'image' || msgType === 'audio') ? msgType : 'text';
  const safeMediaUrl = typeof mediaUrl === 'string' && mediaUrl.trim() ? mediaUrl.trim().slice(0, 500) : null;
  const safeDuration = Math.max(0, parseInt(mediaDuration, 10) || 0);
  const body = typeof rawBody === 'string' ? rawBody.trim() : '';

  if (safeType === 'text' && !body) {
    throw Object.assign(new Error('الرسالة فارغة'), { statusCode: 400 });
  }
  if (safeType !== 'text' && !safeMediaUrl) {
    throw Object.assign(new Error('رابط الوسائط مفقود'), { statusCode: 400 });
  }
  if (body.length > 4000) {
    throw Object.assign(new Error('الرسالة طويلة جداً (الحد الأقصى 4000 حرف)'), { statusCode: 400 });
  }

  const recipient = stmt.getUserById.get(recipientId);
  if (!recipient) {
    throw Object.assign(new Error('المستلم غير موجود'), { statusCode: 404 });
  }
  if (recipient.id === senderUser.id) {
    throw Object.assign(new Error('لا يمكنك مراسلة نفسك'), { statusCode: 400 });
  }

  const safeClientId = typeof clientMsgId === 'string' && clientMsgId.trim()
    ? clientMsgId.trim().slice(0, 80)
    : null;

  let row;
  if (safeClientId) {
    row = stmt.getMessageByClientId.get(senderUser.id, safeClientId);
  }

  let isNew = false;
  if (!row) {
    const now = Date.now();
    const displayBody = body || (safeType === 'image' ? '📷 صورة' : '🎤 رسالة صوتية');
    const info = stmt.insertMessage.run(safeClientId, senderUser.id, recipient.id, displayBody, safeType, safeMediaUrl, safeDuration, now);
    row = stmt.getMessageById.get(Number(info.lastInsertRowid));
    isNew = true;
  }

  const msg = serializeMessage(row, senderUser.username);
  if (isNew) {
    const sent = sendToUser(recipient.id, {
      type: 'message:new',
      message: msg,
    });
    if (sent && !row.delivered_at) {
      // Mark delivered only when peer sends explicit ACK or reads, keeping delivery honest
    }
    // Sync to sender's other open devices
    sendToUser(senderUser.id, {
      type: 'message:sent',
      message: msg,
    });
  }
  return { message: msg, isNew, recipientOnline: isUserOnline(recipient.id) };
}

// ---------------------------------------------------------------------------
// HTTP Server
// ---------------------------------------------------------------------------
const server = http.createServer(async (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');

  if (req.method === 'OPTIONS') {
    res.writeHead(204);
    res.end();
    return;
  }

  const urlObj = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
  const pathname = urlObj.pathname;

  try {
    // Health check
    if (req.method === 'GET' && pathname === '/api/health') {
      let onlineUsers = 0;
      for (const id of socketsByUser.keys()) {
        if (isUserOnline(id)) onlineUsers++;
      }
      return sendJson(res, 200, {
        ok: true,
        app: 'rChat',
        version: '1.0.0',
        onlineUsers,
        timestamp: Date.now(),
      });
    }

    // App version check (in-app updater)
    if (req.method === 'GET' && pathname === '/api/app/version') {
      let manifest = {
        versionCode: 1,
        versionName: '1.0.0',
        apkUrl: '',
        sha256: '',
        changelog: 'الإصدار الأول من تطبيق rChat',
        forceUpdate: false,
        minSupportedVersionCode: 1,
      };
      if (fs.existsSync(VERSION_FILE)) {
        try {
          const parsed = JSON.parse(fs.readFileSync(VERSION_FILE, 'utf8'));
          manifest = { ...manifest, ...parsed };
        } catch (err) {
          console.error('Failed to read version.json:', err.message);
        }
      }
      // Auto-expand relative apkUrl using current request host
      if (manifest.apkUrl && manifest.apkUrl.startsWith('/')) {
        const proto = req.headers['x-forwarded-proto'] || 'http';
        manifest.apkUrl = `${proto}://${req.headers.host}${manifest.apkUrl}`;
      }
      // Auto-compute sha256 if file sits in downloads/ and sha256 omitted
      if (!manifest.sha256 && manifest.apkFile) {
        const safeName = path.basename(manifest.apkFile);
        const apkPath = path.join(DOWNLOADS_DIR, safeName);
        if (fs.existsSync(apkPath)) {
          manifest.sha256 = await sha256File(apkPath);
        }
      }
      return sendJson(res, 200, manifest);
    }

    // Serve uploaded media files (images & voice notes)
    if (req.method === 'GET' && pathname.startsWith('/media/')) {
      const requested = path.basename(decodeURIComponent(pathname.slice('/media/'.length)));
      if (!requested || requested.includes('..')) {
        return sendJson(res, 404, { error: 'الملف غير موجود' });
      }
      const filePath = path.join(MEDIA_DIR, requested);
      if (!filePath.startsWith(MEDIA_DIR) || !fs.existsSync(filePath)) {
        return sendJson(res, 404, { error: 'الملف غير موجود' });
      }
      const ext = path.extname(requested).toLowerCase();
      const mime = ext === '.png' ? 'image/png'
        : ext === '.webp' ? 'image/webp'
        : ext === '.m4a' || ext === '.aac' ? 'audio/mp4'
        : ext === '.ogg' ? 'audio/ogg'
        : 'image/jpeg';
      const stat = fs.statSync(filePath);
      res.writeHead(200, {
        'Content-Type': mime,
        'Content-Length': stat.size,
        'Cache-Control': 'public, max-age=31536000',
        'X-Content-Type-Options': 'nosniff',
      });
      fs.createReadStream(filePath).pipe(res);
      return;
    }

    // Serve APK downloads safely
    if (req.method === 'GET' && pathname.startsWith('/downloads/')) {
      const requested = path.basename(decodeURIComponent(pathname.slice('/downloads/'.length)));
      if (!requested || requested.includes('..') || !requested.endsWith('.apk')) {
        return sendJson(res, 404, { error: 'الملف غير موجود' });
      }
      const filePath = path.join(DOWNLOADS_DIR, requested);
      if (!filePath.startsWith(DOWNLOADS_DIR) || !fs.existsSync(filePath)) {
        return sendJson(res, 404, { error: 'الملف غير موجود' });
      }
      const stat = fs.statSync(filePath);
      res.writeHead(200, {
        'Content-Type': 'application/vnd.android.package-archive',
        'Content-Length': stat.size,
        'Content-Disposition': `attachment; filename="${requested}"`,
        'X-Content-Type-Options': 'nosniff',
      });
      fs.createReadStream(filePath).pipe(res);
      return;
    }

    // Register (username & password only)
    if (req.method === 'POST' && pathname === '/api/auth/register') {
      const body = await readJsonBody(req);
      const username = typeof body.username === 'string' ? body.username.trim() : '';
      const password = typeof body.password === 'string' ? body.password : '';

      if (!isValidUsername(username)) {
        return sendJson(res, 400, {
          error: 'اسم المستخدم يجب أن يكون بين 3 و24 حرفاً بدون مسافات (أحرف، أرقام، _ . -)',
        });
      }
      if (password.length < 4 || password.length > 128) {
        return sendJson(res, 400, {
          error: 'كلمة المرور يجب أن تكون 4 أحرف على الأقل',
        });
      }

      const existing = stmt.getUserByUsername.get(username);
      if (existing) {
        return sendJson(res, 409, { error: 'اسم المستخدم مستخدم بالفعل، اختر اسماً آخر' });
      }

      const { hash, salt } = hashPassword(password);
      const now = Date.now();
      const info = stmt.insertUser.run(username, hash, salt, now, now);
      const userId = Number(info.lastInsertRowid);
      const token = generateToken();
      stmt.insertToken.run(token, userId, now, now + TOKEN_TTL_MS);

      return sendJson(res, 201, {
        token,
        user: { id: userId, username, createdAt: now, lastSeen: now },
      });
    }

    // Login (username & password only)
    if (req.method === 'POST' && pathname === '/api/auth/login') {
      const body = await readJsonBody(req);
      const username = typeof body.username === 'string' ? body.username.trim() : '';
      const password = typeof body.password === 'string' ? body.password : '';

      if (!username || !password) {
        return sendJson(res, 400, { error: 'يرجى إدخال اسم المستخدم وكلمة المرور' });
      }

      const user = stmt.getUserByUsername.get(username);
      if (!user || !verifyPassword(password, user.salt, user.password_hash)) {
        return sendJson(res, 401, { error: 'اسم المستخدم أو كلمة المرور غير صحيحة' });
      }

      const now = Date.now();
      stmt.updateLastSeen.run(now, user.id);
      const token = generateToken();
      stmt.insertToken.run(token, user.id, now, now + TOKEN_TTL_MS);

      return sendJson(res, 200, {
        token,
        user: { id: user.id, username: user.username, createdAt: user.created_at, lastSeen: now },
      });
    }

    // All routes below require authentication
    const authUser = authenticateToken(getAuthToken(req, urlObj));
    if (!authUser) {
      return sendJson(res, 401, { error: 'انتهت الجلسة، يرجى تسجيل الدخول مجدداً' });
    }

    if (req.method === 'POST' && pathname === '/api/auth/logout') {
      stmt.deleteToken.run(authUser.token);
      return sendJson(res, 200, { ok: true });
    }

    if (req.method === 'GET' && pathname === '/api/auth/me') {
      return sendJson(res, 200, {
        user: {
          id: authUser.id,
          username: authUser.username,
          createdAt: authUser.createdAt,
          lastSeen: authUser.lastSeen,
        },
      });
    }

    // Search users
    if (req.method === 'GET' && pathname === '/api/users/search') {
      const q = (urlObj.searchParams.get('q') || '').trim();
      const rows = q
        ? stmt.searchUsers.all(authUser.id, `%${q}%`)
        : stmt.listUsers.all(authUser.id);
      return sendJson(res, 200, {
        users: rows.map((u) => ({
          id: u.id,
          username: u.username,
          online: isUserOnline(u.id),
          lastSeen: u.last_seen,
        })),
      });
    }

    // Conversations list
    if (req.method === 'GET' && pathname === '/api/conversations') {
      const rows = stmt.getConversations.all(authUser.id, authUser.id, authUser.id, authUser.id);
      return sendJson(res, 200, {
        conversations: rows.map((r) => ({
          peer: {
            id: r.peer_id,
            username: r.peer_username,
            online: isUserOnline(r.peer_id),
            lastSeen: r.peer_last_seen,
          },
          lastMessage: {
            id: r.last_msg_id,
            senderId: r.last_msg_sender_id,
            body: r.last_msg_body,
            createdAt: r.last_msg_created_at,
            deliveredAt: r.last_msg_delivered_at || null,
            readAt: r.last_msg_read_at || null,
          },
          unreadCount: r.unread_count,
        })),
      });
    }

    // Pending unread messages (for WorkManager background fallback)
    if (req.method === 'GET' && pathname === '/api/messages/pending') {
      const rows = stmt.getPendingMessages.all(authUser.id);
      return sendJson(res, 200, {
        messages: rows.map((m) => serializeMessage(m, m.sender_username)),
      });
    }

    // Upload media (image or voice note, raw binary up to 8MB)
    if (req.method === 'POST' && pathname === '/api/media/upload') {
      const extParam = (urlObj.searchParams.get('ext') || 'bin').toLowerCase().replace(/[^a-z0-9]/g, '');
      const safeExt = ['jpg', 'jpeg', 'png', 'webp', 'm4a', 'aac', 'ogg'].includes(extParam) ? extParam : 'bin';
      const chunks = [];
      let total = 0;
      await new Promise((resolve, reject) => {
        req.on('data', (c) => {
          total += c.length;
          if (total > MAX_MEDIA_BYTES) {
            req.destroy();
            reject(Object.assign(new Error('حجم الملف يتجاوز 8 ميجابايت'), { statusCode: 413 }));
            return;
          }
          chunks.push(c);
        });
        req.on('end', resolve);
        req.on('error', reject);
      });
      if (chunks.length === 0) {
        return sendJson(res, 400, { error: 'الملف فارغ' });
      }
      const filename = `${crypto.randomUUID()}.${safeExt}`;
      fs.writeFileSync(path.join(MEDIA_DIR, filename), Buffer.concat(chunks));
      return sendJson(res, 201, { url: `/media/${filename}` });
    }

    // Send message
    if (req.method === 'POST' && pathname === '/api/messages') {
      const body = await readJsonBody(req);
      let recipientId = 0;
      if (typeof body.recipientUsername === 'string' && body.recipientUsername.trim()) {
        const u = stmt.getUserByUsername.get(body.recipientUsername.trim());
        recipientId = u ? u.id : 0;
      }
      if (!recipientId) {
        recipientId = parseInt(body.recipientId, 10) || 0;
      }
      if (!recipientId) {
        return sendJson(res, 404, { error: 'المستخدم المستلم غير موجود' });
      }
      const result = createAndDeliverMessage(
        authUser,
        recipientId,
        body.body,
        body.clientMsgId,
        body.msgType,
        body.mediaUrl,
        body.mediaDuration
      );
      return sendJson(res, result.isNew ? 201 : 200, result);
    }

    // Acknowledge delivery
    if (req.method === 'POST' && pathname === '/api/messages/delivered') {
      const body = await readJsonBody(req);
      const ids = Array.isArray(body.messageIds) ? body.messageIds : [];
      const now = Date.now();
      const updatedBySender = new Map();
      for (const rawId of ids.slice(0, 200)) {
        const msgId = parseInt(rawId, 10);
        if (!msgId) continue;
        const msg = stmt.getMessageById.get(msgId);
        if (!msg || msg.recipient_id !== authUser.id || msg.delivered_at) continue;
        stmt.markDelivered.run(now, msgId, authUser.id);
        if (!updatedBySender.has(msg.sender_id)) updatedBySender.set(msg.sender_id, []);
        updatedBySender.get(msg.sender_id).push(msgId);
      }
      for (const [senderId, msgIds] of updatedBySender.entries()) {
        sendToUser(senderId, {
          type: 'message:delivered',
          peerId: authUser.id,
          messageIds: msgIds,
          deliveredAt: now,
        });
      }
      return sendJson(res, 200, { ok: true });
    }

    // Mark conversation read
    if (req.method === 'POST' && pathname === '/api/messages/read') {
      const body = await readJsonBody(req);
      const peerId = parseInt(body.peerId, 10);
      if (!peerId) return sendJson(res, 400, { error: 'معرف المحادثة غير صالح' });
      const now = Date.now();
      const info = stmt.markReadByPair.run(now, now, authUser.id, peerId);
      if (info.changes > 0) {
        sendToUser(peerId, {
          type: 'message:read',
          peerId: authUser.id,
          readAt: now,
        });
      }
      return sendJson(res, 200, { ok: true, count: info.changes });
    }

    // Fetch messages for peer
    const msgMatch = pathname.match(/^\/api\/messages\/(\d+)$/);
    if (req.method === 'GET' && msgMatch) {
      const peerId = parseInt(msgMatch[1], 10);
      const peer = stmt.getUserById.get(peerId);
      if (!peer) return sendJson(res, 404, { error: 'المستخدم غير موجود' });

      const limit = Math.min(Math.max(parseInt(urlObj.searchParams.get('limit') || '60', 10), 1), 150);
      const before = urlObj.searchParams.get('before');
      const after = urlObj.searchParams.get('after');

      let rows;
      if (after) {
        rows = stmt.getMessagesAfter.all(authUser.id, peerId, peerId, authUser.id, parseInt(after, 10) || 0, limit);
      } else if (before) {
        rows = stmt.getMessagesBefore.all(authUser.id, peerId, peerId, authUser.id, parseInt(before, 10) || Date.now(), limit);
        rows.reverse();
      } else {
        rows = stmt.getLatestMessages.all(authUser.id, peerId, peerId, authUser.id, limit);
        rows.reverse();
      }

      return sendJson(res, 200, {
        peer: {
          id: peer.id,
          username: peer.username,
          online: isUserOnline(peer.id),
          lastSeen: peer.last_seen,
        },
        messages: rows.map((m) => serializeMessage(m)),
      });
    }

    return sendJson(res, 404, { error: 'المسار غير موجود' });
  } catch (err) {
    const status = err.statusCode || 500;
    if (status >= 500) {
      console.error('[HTTP ERROR]', req.method, pathname, err);
    }
    return sendJson(res, status, { error: err.message || 'خطأ داخلي في الخادم' });
  }
});

// ---------------------------------------------------------------------------
// WebSocket Server (/ws?token=...)
// ---------------------------------------------------------------------------
const wss = new WebSocketServer({ server, path: '/ws', maxPayload: MAX_BODY_BYTES });

wss.on('connection', (ws, req) => {
  const urlObj = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
  const token = getAuthToken(req, urlObj);
  const user = authenticateToken(token);
  if (!user) {
    ws.close(4001, 'Unauthorized');
    return;
  }

  ws.userId = user.id;
  ws.username = user.username;
  ws.isAlive = true;

  const wasOnline = isUserOnline(user.id);
  if (!socketsByUser.has(user.id)) socketsByUser.set(user.id, new Set());
  socketsByUser.get(user.id).add(ws);

  const now = Date.now();
  stmt.updateLastSeen.run(now, user.id);

  if (!wasOnline) {
    broadcastPresence(user.id, user.username, true, now);
  }

  // Greet client
  ws.send(JSON.stringify({
    type: 'hello',
    userId: user.id,
    username: user.username,
    serverTime: now,
  }));

  ws.on('pong', () => {
    ws.isAlive = true;
  });

  ws.on('message', (data) => {
    ws.isAlive = true;
    let payload;
    try {
      payload = JSON.parse(data.toString('utf8'));
    } catch {
      return;
    }

    try {
      switch (payload.type) {
        case 'ping':
          ws.send(JSON.stringify({ type: 'pong', ts: Date.now() }));
          break;

        case 'message:send': {
          const recipientId = parseInt(payload.recipientId, 10);
          if (!recipientId) return;
          const result = createAndDeliverMessage(user, recipientId, payload.body, payload.clientMsgId);
          ws.send(JSON.stringify({
            type: 'message:ack',
            clientMsgId: payload.clientMsgId || null,
            message: result.message,
          }));
          break;
        }

        case 'message:delivered': {
          const ids = Array.isArray(payload.messageIds) ? payload.messageIds : [];
          const ts = Date.now();
          const bySender = new Map();
          for (const rawId of ids.slice(0, 200)) {
            const msgId = parseInt(rawId, 10);
            if (!msgId) continue;
            const msg = stmt.getMessageById.get(msgId);
            if (!msg || msg.recipient_id !== user.id || msg.delivered_at) continue;
            stmt.markDelivered.run(ts, msgId, user.id);
            if (!bySender.has(msg.sender_id)) bySender.set(msg.sender_id, []);
            bySender.get(msg.sender_id).push(msgId);
          }
          for (const [senderId, msgIds] of bySender.entries()) {
            sendToUser(senderId, {
              type: 'message:delivered',
              peerId: user.id,
              messageIds: msgIds,
              deliveredAt: ts,
            });
          }
          break;
        }

        case 'message:read': {
          const peerId = parseInt(payload.peerId, 10);
          if (!peerId) return;
          const ts = Date.now();
          const info = stmt.markReadByPair.run(ts, ts, user.id, peerId);
          if (info.changes > 0) {
            sendToUser(peerId, {
              type: 'message:read',
              peerId: user.id,
              readAt: ts,
            });
          }
          break;
        }

        case 'typing:start':
        case 'typing:stop': {
          const peerId = parseInt(payload.peerId, 10);
          if (!peerId) return;
          sendToUser(peerId, {
            type: payload.type,
            userId: user.id,
            username: user.username,
          });
          break;
        }

        default:
          break;
      }
    } catch (err) {
      ws.send(JSON.stringify({
        type: 'error',
        clientMsgId: payload.clientMsgId || null,
        error: err.message || 'خطأ في معالجة الطلب',
      }));
    }
  });

  ws.on('close', () => {
    const set = socketsByUser.get(user.id);
    if (set) {
      set.delete(ws);
      if (set.size === 0) socketsByUser.delete(user.id);
    }
    const leftAt = Date.now();
    stmt.updateLastSeen.run(leftAt, user.id);
    if (!isUserOnline(user.id)) {
      broadcastPresence(user.id, user.username, false, leftAt);
    }
  });

  ws.on('error', () => {
    // Prevent crash on abrupt client disconnect
  });
});

// Keep-alive ping loop (detects dead mobile connections cleanly)
const heartbeatTimer = setInterval(() => {
  for (const ws of wss.clients) {
    if (ws.isAlive === false) {
      try { ws.terminate(); } catch {}
      continue;
    }
    ws.isAlive = false;
    try { ws.ping(); } catch {}
  }
}, 25000);

// Periodic expired token cleanup (hourly)
const cleanupTimer = setInterval(() => {
  try {
    stmt.cleanupExpiredTokens.run(Date.now());
  } catch {}
}, 3600000);

process.on('uncaughtException', (err) => {
  console.error('[UNCAUGHT]', err);
});
process.on('unhandledRejection', (err) => {
  console.error('[UNHANDLED]', err);
});

function shutdown() {
  clearInterval(heartbeatTimer);
  clearInterval(cleanupTimer);
  wss.close();
  server.close(() => {
    try { db.close(); } catch {}
    process.exit(0);
  });
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);

server.listen(PORT, HOST, () => {
  console.log(`rChat server running on http://${HOST}:${PORT}`);
});
