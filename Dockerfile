FROM node:22-alpine
LABEL org.opencontainers.image.title="Mesina Farms Unified Support" org.opencontainers.image.version="1.06.0"
WORKDIR /app
COPY package*.json ./
RUN npm install --omit=dev \
    && node -e "const oidc=require('express-openid-connect'); if (typeof oidc.auth !== 'function') { console.error('express-openid-connect.auth is unavailable'); process.exit(1); } console.log('OIDC CommonJS export check passed');"
COPY . .
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN apk add --no-cache su-exec \
    && mkdir -p /app/uploads \
    && chown -R node:node /app/uploads \
    && chmod 755 /app/uploads \
    && chmod +x /usr/local/bin/docker-entrypoint.sh
ENV NODE_ENV=production
EXPOSE 3000
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["npm","start"]
