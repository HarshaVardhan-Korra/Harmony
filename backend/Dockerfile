# Docker image for hosts that use containers (Railway, Fly.io, VPS, etc.)
FROM node:22-alpine

WORKDIR /app

# Install backend dependencies first for better layer caching
COPY backend/package.json backend/package-lock.json ./
RUN npm ci --omit=dev

# Copy backend code and the frontend it serves
COPY backend/ ./
COPY frontend/ /frontend/

ENV NODE_ENV=production
EXPOSE 5000

CMD ["node", "server.js"]
