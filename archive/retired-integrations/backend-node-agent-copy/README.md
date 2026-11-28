# QRO Sentinel Node.js agent

The kit supports CommonJS directly. Node.js ESM applications can use the CommonJS
exports as a default import (`import sentinel from "@qro-sentinel/node-agent"`).
The agent needs Node.js 20+ and uses only Node.js built-ins; Express is only
needed when the monitored application already uses Express/Connect.

## Install

Copy this folder into the monitored backend (never the React/public directory),
then install it locally alongside the backend:

```powershell
npm install ./integration-kits/node-agent
```

Configure `SENTINEL_ENDPOINT`, `SENTINEL_INTEGRATION_ID`, and either secret-file
paths (`SENTINEL_TOKEN_FILE`, `SENTINEL_IP_HASH_SECRET_FILE`) or direct secret
values for development only. In production, direct secret environment variables
are ignored. Generate an HMAC key of at least 32 bytes independently from the
Sentinel token. Do not put credentials in React `VITE_*` variables, source
control, frontend builds, or request logs.

The previous names `SENTINEL_TELEMETRY_ENDPOINT`,
`SENTINEL_INTEGRATION_TOKEN`, and `SENTINEL_IP_HMAC_KEY` remain aliases for
local development compatibility. `SENTINEL_ENDPOINT` takes precedence.

## Express / Connect

```js
const { createAgent } = require("@qro-sentinel/node-agent");
const { createExpressMiddleware } = require("@qro-sentinel/node-agent/express-adapter");
const agent = createAgent();
app.use(createExpressMiddleware(agent));
```

Register the middleware before routes if Express route templates are needed.
Health endpoints and common static resources are excluded by default. Add
application-specific exclusions using `excludePaths`.

## Native Node.js HTTP

Wrap the application's existing request handler without changing its routing:

```js
const { createAgent } = require("@qro-sentinel/node-agent");
const { createHttpHandler } = require("@qro-sentinel/node-agent/generic-http-adapter");
const agent = createAgent();
const server = http.createServer(createHttpHandler(existingHandler, agent)).listen(3000);

process.once("SIGTERM", () => {
  server.close(() => void agent.close({ flushTimeoutMs: 1500 }));
});
```

Unknown path segments are replaced by placeholders; query strings and fragments are removed.
For useful route templates, pass a `routeResolver` that returns a static,
non-sensitive route template. Never return user identifiers, tokens, or secrets.
No request/response bodies or sensitive headers are collected.

The agent captures requests on HTTP response completion, queues up to 500
events, sends at 5-second intervals or batches of 25, and retries transient
failures a bounded number of times. Events expire in memory after ten minutes.
Queue and send counters are available from `agent.metrics()`. Sentinel
unavailability does not block the site's response flow.

The agent uses the socket peer address by default and ignores forwarded headers
unless the immediate peer matches an explicitly configured
`SENTINEL_TRUST_PROXY_CIDRS` CIDR. Configure only a dedicated proxy network or
proxy CIDRs you control. The proxy must overwrite forwarded headers; never set
Express `trust proxy` globally for this agent. If the trusted proxy provides no
valid chain, the observed proxy address is classified as `proxy_observed`.
IPv4 is masked to /24 and IPv6 to /48 before transmission, and
`source_ip_hash` is HMAC-SHA256 using the private IP-hash secret. Events contain
`source_ip_kind` (`client_verified`, `proxy_observed`, or `unknown`).

On SIGTERM, stop accepting new requests first, then call
`agent.close({ flushTimeoutMs: 1500 })`. The queue is memory-only and is
discarded after the bounded shutdown window; container restarts do not retain
unsent events.

## Docker Compose example

The controlled target application, Dockerfile, Compose files, and optional
Nginx TLS proxy are in `../examples/docker-node-target/README.md`. The app
runs on a bridge network, publishes no production port, reads Docker Secrets
from `/run/secrets`, and sends outbound HTTPS to the configured Sentinel URL.
It does not need the Docker Socket, host networking, elevated privileges, or
fixed container IPs.

## FTP/SFTP and cPanel / NEUBOX

FTP/SFTP transfers files; it does not run Node.js. Before deploying, confirm the
hosting plan exposes a Node.js Application Manager, Passenger, or Web Apps
feature and supports the required Node.js runtime and process restart. Do not
modify Apache or cPanel configuration files for this kit.

1. Install the kit and dependencies locally in the backend workspace.
2. Keep the Sentinel endpoint and integration ID plus the token and IP-hash
   key in the hosting provider's private application environment or secret-file
   mechanism, not in public files.
3. Upload the backend application, its built output, and production
   dependencies using the provider's documented Node.js deployment flow.
4. Restart/redeploy the Node.js application through its Application Manager,
   Passenger, or Web Apps panel.
5. Check the provider's application startup status/logs for a successful
   backend start. The agent intentionally never logs credentials.
6. Make normal requests to the application, then check the integration state
   and received event counters in QRO Sentinel.

If the plan lacks a supported Node.js application runner, the integration
cannot operate there; FTP/SFTP alone is insufficient. Verify exact runtime,
entry-point, and environment-variable support with NEUBOX for the specific
hosting plan before declaring it operational.
