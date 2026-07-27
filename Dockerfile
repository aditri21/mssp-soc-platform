# MSSP SOC AI Platform - production image
FROM node:20-alpine
WORKDIR /app
ENV NODE_ENV=production
# install deps first for layer caching
COPY package*.json ./
RUN npm install --omit=dev --no-audit --no-fund
COPY . .
# non-root
RUN addgroup -S soc && adduser -S soc -G soc && mkdir -p /app/data && chown -R soc:soc /app
USER soc
EXPOSE 8899
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8899/api/health || exit 1
CMD ["node","server.js"]
