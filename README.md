# rChat Server

خادم مراسلة خفيف وفوري لتطبيق **rChat** (مبني على Node.js 22 + WebSocket + SQLite المدمج).

## النشر السريع (دقيقتان)

### Railway (موصى به)
1. افتح [railway.app](https://railway.app) وسجّل الدخول بـ GitHub.
2. اضغط **New Project → Deploy from GitHub repo** واختر هذا المستودع (`rchat-server`).
3. أضف **Volume** مربوط بالمسار `/app/data` لحفظ الحسابات والرسائل بشكل دائم.
4. من تبويب **Settings → Networking** اضغط **Generate Domain** للحصول على رابط `https://...` جاهز.

### Render
1. افتح [render.com](https://render.com) وسجّل الدخول بـ GitHub.
2. اضغط **New → Web Service** واختر هذا المستودع.
3. سيتعرّف تلقائياً على `Dockerfile` و`render.yaml`.
4. انسخ الرابط `https://...` بعد انتهاء النشر.

### Fly.io
```bash
fly launch --copy-config --no-deploy
fly volumes create rchat_data --size 1 --region cdg
fly deploy
```

### VPS / Docker Compose
```bash
docker compose up -d --build
```

## فحص حالة الخادم
`GET /api/health` → يعيد `{ "ok": true, "app": "rChat", ... }`

## إصدار تحديث جديد للتطبيق
1. ارفع `rChat-X.Y.Z.apk` إلى مجلد `downloads/` أو إلى GitHub Releases.
2. عدّل `version.json` بالرقم والرابط الجديدين.
