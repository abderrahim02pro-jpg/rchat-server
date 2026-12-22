FROM node:22-alpine
WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev
COPY server.js version.json ./
COPY downloads ./downloads
RUN mkdir -p /app/data /app/downloads
EXPOSE 3000
ENV PORT=3000
ENV DATA_DIR=/app/data
ENV DOWNLOADS_DIR=/app/downloads
CMD ["node", "server.js"]
