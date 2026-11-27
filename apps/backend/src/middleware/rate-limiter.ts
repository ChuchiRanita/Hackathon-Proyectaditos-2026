import type { RequestHandler } from "express";

interface RateLimitBucket {
  startedAt: number;
  requests: number;
}

interface RateLimitOptions {
  maximumRequests: number;
  windowMs: number;
  message: string;
}

const maximumTrackedClients = 10_000;

export function createRateLimiter({
  maximumRequests,
  windowMs,
  message
}: RateLimitOptions): RequestHandler {
  const clients = new Map<string, RateLimitBucket>();

  return (request, response, next) => {
    const key = request.ip ?? request.socket.remoteAddress ?? "unknown";
    const now = Date.now();
    let bucket = clients.get(key);

    if (!bucket || now - bucket.startedAt >= windowMs) {
      if (!bucket && clients.size >= maximumTrackedClients) {
        for (const [client, entry] of clients) {
          if (now - entry.startedAt >= windowMs) clients.delete(client);
        }
      }

      if (!bucket && clients.size >= maximumTrackedClients) {
        response.status(429).json({ error: message });
        return;
      }

      bucket = { startedAt: now, requests: 0 };
      clients.set(key, bucket);
    }

    if (bucket.requests >= maximumRequests) {
      const retryAfter = Math.max(
        1,
        Math.ceil((windowMs - (now - bucket.startedAt)) / 1000)
      );
      response.setHeader("Retry-After", String(retryAfter));
      response.status(429).json({ error: message });
      return;
    }

    bucket.requests += 1;
    next();
  };
}
