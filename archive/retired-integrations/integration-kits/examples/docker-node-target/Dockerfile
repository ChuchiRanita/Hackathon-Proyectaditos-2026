FROM node:22.14.0-alpine3.21 AS dependencies

WORKDIR /workspace
COPY node-agent ./node-agent
COPY examples/docker-node-target/package.json examples/docker-node-target/package-lock.json ./examples/docker-node-target/
WORKDIR /workspace/examples/docker-node-target
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund

FROM node:22.14.0-alpine3.21 AS runtime

ENV NODE_ENV=production \
    PORT=3000
WORKDIR /app
COPY --from=dependencies --chown=node:node /workspace/examples/docker-node-target/node_modules ./node_modules
COPY --chown=node:node examples/docker-node-target/package.json ./package.json
COPY --chown=node:node examples/docker-node-target/src ./src
USER node
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:3000/health').then((r) => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"
CMD ["node", "src/server.cjs"]
