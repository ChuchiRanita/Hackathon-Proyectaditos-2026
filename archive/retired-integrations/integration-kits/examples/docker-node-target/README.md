# Docker Node.js target laboratory

This controlled example runs an application backend and the existing QRO
Sentinel Node.js agent in one Docker container. It does not build or run QRO
Sentinel. The agent sends telemetry only to the HTTPS endpoint configured for
the selected integration.

## Before deploying

- Node.js 20+ and Docker Compose v2 are required to build and run the example.
- Create an integration for a DNS-verified lab site in QRO Sentinel. Keep its
  one-time token private.
- Use a reachable Sentinel HTTPS endpoint with a certificate trusted by Node.
  Do not disable TLS verification. The local backend's plain HTTP development
  URL is not automatically reachable from a container.
- Keep `integration-kits/node-agent` adjacent to `integration-kits/examples`
  when copying this example to another Docker host; the build context is the
  `integration-kits` directory and the dependency is a local package.

## Development: application only

This mode needs no Sentinel credentials and disables the agent. The application
port is bound to loopback only:

```sh
docker compose -f compose.dev.yaml up --build
curl http://127.0.0.1:3100/health
curl http://127.0.0.1:3100/lab/request
docker compose -f compose.dev.yaml down
```

The app's `/health` endpoint is excluded from telemetry by the adapter. Other
normal requests are captured when the agent is enabled.

## Production-style Compose

Copy the placeholder environment file, then set the real endpoint, integration
ID, and the trusted proxy CIDR only after verifying the network topology:

```sh
cp env.example .env
```

Create the secret files outside source control. Example on a Linux deployment
host:

```sh
umask 077
mkdir -p secrets
chmod 700 secrets
read -rsp 'Paste the one-time Sentinel token: ' TOKEN
printf '%s' "$TOKEN" > secrets/sentinel_ingest_token
unset TOKEN
openssl rand -hex 32 > secrets/sentinel_ip_hash_secret
chmod 600 secrets/sentinel_ingest_token secrets/sentinel_ip_hash_secret
```

Set `SENTINEL_ENDPOINT`, `SENTINEL_INTEGRATION_ID`, and
`SENTINEL_TRUST_PROXY_CIDRS` in `.env`. The token and HMAC key are mounted as
Docker Secrets and are not passed as environment values or build arguments.
Then build and start the app:

```sh
docker compose --env-file .env up --build -d app
docker compose --env-file .env ps
docker compose --env-file .env logs -f app
docker compose --env-file .env down
```

`compose.yaml` exposes port 3000 only to containers on its bridge network; it
does not publish an application port to the host. It enables a read-only
filesystem, bounded `/tmp`, non-root Node user, dropped capabilities,
`no-new-privileges`, healthcheck, CPU/memory/PID limits, restart policy, and
rotated `json-file` logs. The agent uses outbound HTTPS only.

### Optional Nginx reverse proxy

The proxy is a separate Compose project and publishes the only public ports
(80/443). Its upstream is the app service on the dedicated bridge network.
Prepare a valid certificate and key at `secrets/tls.crt` and `secrets/tls.key`
using your certificate-management process. Do not commit them.

Start the app first so its named network exists, then run:

```sh
docker compose -f proxy/compose.proxy.yaml up -d
docker compose -f proxy/compose.proxy.yaml logs -f reverse-proxy
docker compose -f proxy/compose.proxy.yaml down
```

The sample Nginx config overwrites `X-Forwarded-For` with the peer it observed;
it does not append a client-supplied value. For this single-proxy topology,
inspect the actual dedicated bridge subnet before setting
`SENTINEL_TRUST_PROXY_CIDRS`:

```sh
docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' qro-docker-target-net
```

Set that verified subnet in `.env`, then recreate the app. This trusts the
dedicated network, not a fixed container address. Keep only the app and
authorized proxy on it. If other containers share that subnet, use a narrower
verified proxy range or separate the network. After network recreation,
inspect the subnet again. Never use `0.0.0.0/0`, `::/0`, or trust a forwarded
header without verifying the immediate peer.

When no reverse proxy is used, do not set a trusted proxy CIDR. The socket peer
is used and marked `client_verified`. If the peer is a configured proxy but its
forwarded chain is missing or invalid, only the observed proxy address is
retained and marked `proxy_observed`; an unverifiable peer is `unknown`.

For Nginx, Caddy, Traefik, or another authorized proxy outside this sample,
configure it to replace forwarded headers and block direct public access to the
backend. Do not change global proxy configuration without knowing the
deployment. If another proxy sits in front of this one, validate that chain
separately instead of trusting arbitrary forwarded values.

## Integrating an existing backend

1. Copy `integration-kits/node-agent` into the backend project, not the React
   public source tree. Install it as a local package with
   `npm install ./path/to/node-agent`.
2. In an Express app, create one agent and register
   `createExpressMiddleware(agent)` before routes. In native Node HTTP, wrap the
   existing handler with `createHttpHandler`.
3. Put endpoint and integration ID in the server's private environment.
   Mount `SENTINEL_TOKEN_FILE` and `SENTINEL_IP_HASH_SECRET_FILE` as files.
   Use separate credentials for each site; the IP HMAC key is independent.
4. On SIGTERM, stop accepting requests and call
   `agent.close({ flushTimeoutMs: 1500 })`. The close drains only for a bounded
   period and then discards queued events.
5. Build and deploy the backend. Generate ordinary lab requests, then check
   the integration's last-seen time and events in Sentinel's monitoring
   dashboard.

For development outside Docker, direct secret environment variables are
accepted only when `NODE_ENV` is not `production`; the agent emits a structured
warning. Prefer temporary secret files even in development. Direct values are
ignored in production.

## Source, logs, and privacy boundaries

- `application_agent` events are completed HTTP requests observed inside the
  Node.js process. Bodies, cookies, authorization headers, and request/response
  payloads are not captured.
- `docker compose logs app` shows application/container stdout and stderr. It
  is not an HTTP access-log stream.
- Reverse-proxy access/error logs are a separate source and are not collected
  by this in-process agent. Requests blocked by a proxy or firewall before they
  reach Node.js are invisible to it.

The agent uses a bounded in-memory queue, batches, timeout, limited retries,
backoff, and event counters. A Sentinel outage does not block the site's
responses, but unsent events are lost on process/container restart. Do not
interpret Docker as DDoS or web-attack protection.

## Checks and troubleshooting

From the repository root, run `npm run test:agent`, backend tests, and
`npm run build`. With Docker available, validate this example using:

```sh
docker compose --env-file .env config
docker compose --env-file .env build app
docker compose --env-file .env up -d app
curl http://127.0.0.1:3100/health
docker compose --env-file .env logs app
```

The production app deliberately has no host-published port. Use the dev
Compose file for the loopback-only `3100` endpoint, or reach production through
the configured proxy. Check the following without printing secret contents:

- Startup says required configuration is missing: check the integration ID,
  secret file mounts, file permissions, and exact file paths.
- `send_failed` in structured logs: verify DNS, outbound HTTPS, certificate
  chain, endpoint, and central API availability.
- Integration remains pending/inactive: confirm the token belongs to this
  site's integration, the integration is not revoked, and normal requests
  reached the backend.
- `proxy_observed`: confirm the socket peer is inside the explicitly trusted
  proxy CIDR and that the proxy overwrites forwarded headers.
- No request events: confirm middleware/adapter registration and that the path
  is not an excluded health/static route.
- Compose cannot create a secret: create the named files locally with
  restrictive permissions; never add them to Git or the Docker build context.

To rotate credentials, regenerate the integration in QRO Sentinel, replace the
mounted token file, then recreate the app container. To revoke, revoke the
integration in Sentinel; subsequent ingestion requests are rejected. Update
the agent by replacing the local kit, regenerating the package lock if its
version changes, rebuilding, and deploying the image.
