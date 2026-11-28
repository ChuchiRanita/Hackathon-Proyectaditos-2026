"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const net = require("node:net");

const VERSION = "1.1.0";

function isTrustedAddress(address, trustedProxies) {
  const parsedAddress = parseAddress(address);
  if (!parsedAddress) return false;
  return trustedProxies.some((cidr) => {
    if (cidr.version !== parsedAddress.version) return false;
    const shift = BigInt(cidr.bits - cidr.prefix);
    return (parsedAddress.value >> shift) === (cidr.value >> shift);
  });
}

function parseAddress(address) {
  const normalized = canonicalIp(address);
  const version = normalized ? net.isIP(normalized) : 0;
  if (version === 4) {
    const value = normalized.split(".").reduce(
      (result, octet) => (result << 8n) | BigInt(Number(octet)),
      0n
    );
    return { version, bits: 32, value };
  }
  if (version === 6) {
    const value = normalized.split(":").reduce(
      (result, group) => (result << 16n) | BigInt(parseInt(group, 16)),
      0n
    );
    return { version, bits: 128, value };
  }
  return null;
}

function parseProxyCidrs(value) {
  if (!value || (typeof value === "string" && !value.trim())) return [];
  const entries = Array.isArray(value) ? value : String(value).split(",");
  return entries.map((entry) => {
    const cidr = String(entry).trim();
    const parts = cidr.split("/");
    if (parts.length > 2) throw new Error("Invalid trusted proxy CIDR configuration.");
    const address = parseAddress(parts[0]);
    const prefix = parts.length === 2 ? Number(parts[1]) : address && address.bits;
    if (
      !address ||
      !Number.isInteger(prefix) ||
      prefix < 1 ||
      prefix > address.bits
    ) {
      throw new Error("Invalid trusted proxy CIDR configuration.");
    }
    return { ...address, prefix };
  });
}

function resolveSourceAddress(remoteAddress, forwardedFor, trustedProxies) {
  const peer = parseAddress(remoteAddress);
  if (!peer) return { address: null, kind: "unknown" };
  if (!isTrustedAddress(remoteAddress, trustedProxies)) {
    return { address: remoteAddress, kind: "client_verified" };
  }
  if (typeof forwardedFor !== "string") {
    return { address: remoteAddress, kind: "proxy_observed" };
  }
  const chain = forwardedFor.split(",").map((part) => part.trim()).filter(Boolean);
  if (chain.length === 0 || chain.some((address) => !parseAddress(address))) {
    return { address: remoteAddress, kind: "proxy_observed" };
  }
  for (let index = chain.length - 1; index >= 0; index -= 1) {
    if (!isTrustedAddress(chain[index], trustedProxies)) {
      return { address: chain[index], kind: "client_verified" };
    }
  }
  return { address: remoteAddress, kind: "proxy_observed" };
}

function writeStructuredLog(record) {
  try {
    process.stderr.write(`${JSON.stringify(record)}\n`);
  } catch {
    return;
  }
}

function emitStructuredLog(record, logger) {
  try {
    if (typeof logger === "function") logger(record);
    else writeStructuredLog(record);
  } catch {
    return;
  }
}

function canonicalIp(address) {
  const normalized = String(address || "").replace(/^::ffff:/i, "");
  if (net.isIP(normalized) === 4) return normalized.split(".").map(Number).join(".");
  if (net.isIP(normalized) !== 6) return null;

  let value = normalized.toLowerCase();
  const ipv4Tail = value.match(/(?:^|:)(\d+\.\d+\.\d+\.\d+)$/);
  if (ipv4Tail) {
    const octets = ipv4Tail[1].split(".").map(Number);
    value = value.slice(0, -ipv4Tail[1].length) +
      ((octets[0] << 8) | octets[1]).toString(16) + ":" +
      ((octets[2] << 8) | octets[3]).toString(16);
  }
  const halves = value.split("::");
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves[1] ? halves[1].split(":") : [];
  const groups = halves.length === 2
    ? [...left, ...Array(8 - left.length - right.length).fill("0"), ...right]
    : left;
  return groups.length === 8 ? groups.map((group) => parseInt(group || "0", 16).toString(16).padStart(4, "0")).join(":") : null;
}

function maskIp(address) {
  const ip = canonicalIp(address);
  if (!ip) return null;
  if (net.isIP(ip) === 4) return `${ip.split(".").slice(0, 3).join(".")}.0/24`;
  return `${ip.split(":").slice(0, 3).join(":")}::/48`;
}

function safeRoute(route, isTemplate = false) {
  const pathname = String(route || "/").split(/[?#]/, 1)[0].slice(0, 512);
  return pathname.split("/").map((segment) => {
    if (!segment) return "";
    if (isTemplate && /^:[A-Za-z][A-Za-z0-9_]{0,31}$/.test(segment)) return ":param";
    if (!isTemplate) return ":param";
    if (
      /^[a-z][a-z-]{0,31}$/i.test(segment) &&
      !/^(?:me|user|users|account|profile|email|phone|token|key|secret)$/i.test(segment)
    ) return segment.toLowerCase();
    return ":segment";
  }).join("/") || "/";
}

function readSecretFile(filePath, label) {
  if (!filePath) return null;
  try {
    const value = fs.readFileSync(filePath, "utf8").trim();
    if (!value) throw new Error("empty secret");
    return value;
  } catch {
    throw new Error(`Unable to read configured ${label} secret file.`);
  }
}

function disabledAgent() {
  return {
    capture: () => false,
    flush: async () => {},
    metrics: () => ({ captured: 0, sent: 0, discarded: 0, failedBatches: 0, queued: 0 }),
    close: async () => {},
    _safeRoute: safeRoute
  };
}

function createAgent(options = {}) {
  const enabledSetting = options.enabled ?? process.env.SENTINEL_AGENT_ENABLED;
  if (enabledSetting === false || /^(?:false|0|no)$/i.test(String(enabledSetting || ""))) {
    return disabledAgent();
  }

  const endpoint = options.endpoint ||
    process.env.SENTINEL_ENDPOINT ||
    process.env.SENTINEL_TELEMETRY_ENDPOINT;
  const integrationId = options.integrationId || process.env.SENTINEL_INTEGRATION_ID;
  const tokenFile = options.tokenFile || process.env.SENTINEL_TOKEN_FILE;
  const ipHashSecretFile = options.ipHashSecretFile || process.env.SENTINEL_IP_HASH_SECRET_FILE;
  const directSecretsAllowed = process.env.NODE_ENV !== "production";
  const directToken = directSecretsAllowed
    ? options.token || process.env.SENTINEL_INTEGRATION_TOKEN
    : null;
  const directIpHashSecret = directSecretsAllowed
    ? options.anonymizationKey || process.env.SENTINEL_IP_HMAC_KEY
    : null;
  const token = readSecretFile(tokenFile, "ingest token") ||
    directToken;
  const anonymizationKey = readSecretFile(ipHashSecretFile, "IP hash") ||
    directIpHashSecret;
  const agentVersion = options.agentVersion || VERSION;
  if ([endpoint, token, integrationId, anonymizationKey].some(
    (value) => typeof value !== "string" || value.trim().length === 0
  )) {
    throw new Error("Missing required QRO Sentinel agent configuration.");
  }
  if (
    !/^[A-Za-z0-9_-]{40,64}$/.test(token) ||
    !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(integrationId) ||
    Buffer.byteLength(anonymizationKey) < 32 ||
    anonymizationKey === token
  ) {
    throw new Error("Invalid QRO Sentinel agent credentials or privacy key.");
  }
  if (directToken || directIpHashSecret) {
    emitStructuredLog({
      level: "warn",
      component: "qro-sentinel-agent",
      event: "direct_secret_environment_development_only",
      timestamp: new Date().toISOString()
    }, options.logger);
  }
  let url;
  try {
    url = new URL(endpoint);
  } catch {
    throw new Error("Invalid QRO Sentinel telemetry endpoint.");
  }
  if (url.username || url.password || url.search || url.hash) {
    throw new Error("Telemetry endpoint URLs must not contain credentials or query values.");
  }
  const localHttp = url.protocol === "http:" &&
    ["localhost", "127.0.0.1", "::1"].includes(url.hostname.replace(/^\[|\]$/g, ""));
  if (url.protocol !== "https:" && !localHttp) {
    throw new Error("QRO Sentinel telemetry endpoint must use HTTPS.");
  }

  const queueLimit = Math.max(1, Math.min(Number(options.queueLimit) || 500, 100_000));
  const batchSize = Math.max(1, Math.min(Number(options.batchSize) || 25, 50));
  const flushIntervalMs = Math.max(250, Math.min(Number(options.flushIntervalMs) || 5000, 60_000));
  const maxRetries = Math.max(0, Math.min(Number(options.maxRetries ?? 3), 10));
  const maxAgeMs = Math.max(1000, Number(options.maxAgeMs) || 10 * 60_000);
  const timeoutMs = Math.max(250, Math.min(Number(options.timeoutMs) || 5000, 30_000));
  const trustedProxies = parseProxyCidrs(
    options.trustProxyCidrs ??
    process.env.SENTINEL_TRUST_PROXY_CIDRS ??
    (options.trustedProxies || [])
  );
  const fetchImpl = options.fetch || globalThis.fetch;
  if (typeof fetchImpl !== "function") throw new Error("Node.js fetch is required.");

  let queue = [];
  let closing = false;
  let closed = false;
  let activeFlush = null;
  let activeController = null;
  let retryTimer = null;
  const metrics = { captured: 0, sent: 0, discarded: 0, failedBatches: 0 };

  function report(code) {
    if (typeof options.onError === "function") {
      try { options.onError(code); } catch { /* telemetry callbacks must not affect the host app */ }
    }
    const record = {
      level: "warn",
      component: "qro-sentinel-agent",
      event: "telemetry_send_failure",
      code,
      timestamp: new Date().toISOString()
    };
    emitStructuredLog(record, options.logger);
  }

  function pruneQueue(now = Date.now()) {
    const before = queue.length;
    queue = queue.filter((item) => now - item.queuedAt <= maxAgeMs);
    metrics.discarded += before - queue.length;
  }

  function capture(input) {
    if (closing || closed) return false;
    try {
      const source = resolveSourceAddress(
        input.remoteAddress,
        input.forwardedFor,
        trustedProxies
      );
      const canonical = canonicalIp(source.address);
      const method = String(input.httpMethod || "GET").toUpperCase().slice(0, 12);
      const event = {
        event_id: crypto.randomUUID(),
        event_type: "http_request",
        timestamp: new Date().toISOString(),
        http_method: /^[A-Z]{1,12}$/.test(method) ? method : "OTHER",
        route: safeRoute(input.route, input.routeIsTemplate === true),
        status_code: Number.isInteger(input.statusCode) && input.statusCode >= 100 && input.statusCode <= 599
          ? input.statusCode
          : 500,
        duration_ms: Math.min(3_600_000, Math.max(0, Number(input.durationMs) || 0)),
        response_size: Math.min(1_000_000_000, Math.floor(Math.max(0, Number(input.responseSize) || 0))),
        source_ip_kind: source.kind,
        source_ip_hash: canonical
          ? crypto.createHmac("sha256", anonymizationKey).update(canonical).digest("hex")
          : null,
        source_ip_masked: canonical ? maskIp(canonical) : null,
        user_agent: String(input.userAgent || "").replace(/[\u0000-\u001f\u007f]/g, "").slice(0, 256) || null,
        integration_id: integrationId,
        agent_version: agentVersion
      };
      pruneQueue();
      if (queue.length >= queueLimit) {
        queue.shift();
        metrics.discarded += 1;
      }
      queue.push({ event, queuedAt: Date.now(), attempts: 0 });
      metrics.captured += 1;
      if (queue.length >= batchSize) void flush();
      return true;
    } catch {
      report("capture_failed");
      metrics.discarded += 1;
      return false;
    }
  }

  async function sendBatch() {
    pruneQueue();
    if (queue.length === 0 || closed) return;
    const batch = queue.splice(0, batchSize);
    const controller = new AbortController();
    activeController = controller;
    const timeout = setTimeout(() => controller.abort(), timeoutMs);
    if (typeof timeout.unref === "function") timeout.unref();
    try {
      const response = await fetchImpl(endpoint, {
        method: "POST",
        headers: {
          authorization: `Bearer ${token}`,
          "content-type": "application/json"
        },
        body: JSON.stringify({ events: batch.map((item) => item.event) }),
        signal: controller.signal
      });
      if (!response.ok) {
        const retryable = response.status === 429 || response.status >= 500;
        if (retryable) throw new Error("retryable");
        metrics.failedBatches += 1;
        metrics.discarded += batch.length;
        report(`http_${response.status}`);
      } else {
        metrics.sent += batch.length;
      }
    } catch {
      metrics.failedBatches += 1;
      if (closing || closed) {
        metrics.discarded += batch.length;
        report("shutdown_send_failed");
        return;
      }
      const now = Date.now();
      const retrying = [];
      for (const item of batch) {
        item.attempts += 1;
        if (item.attempts <= maxRetries && now - item.queuedAt <= maxAgeMs) retrying.push(item);
        else metrics.discarded += 1;
      }
      const combinedQueue = retrying.concat(queue);
      if (combinedQueue.length > queueLimit) {
        metrics.discarded += combinedQueue.length - queueLimit;
      }
      queue = combinedQueue.slice(0, queueLimit);
      report("send_failed");
      if (retrying.length > 0) {
        const delay = Math.min(30_000, 250 * (2 ** Math.min(retrying[0].attempts, 7)));
        retryTimer = setTimeout(() => {
          retryTimer = null;
          void flush();
        }, delay);
        if (typeof retryTimer.unref === "function") retryTimer.unref();
      }
    } finally {
      clearTimeout(timeout);
      activeController = null;
    }
  }

  function flush() {
    if (activeFlush) return activeFlush;
    if (closed || queue.length === 0) return Promise.resolve();
    const operation = sendBatch();
    activeFlush = operation.finally(() => {
      activeFlush = null;
    });
    return activeFlush;
  }

  async function settleOrTimeout(operation, milliseconds) {
    let timer;
    try {
      await Promise.race([
        operation,
        new Promise((resolve) => { timer = setTimeout(resolve, milliseconds); })
      ]);
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  const timer = setInterval(() => void flush(), flushIntervalMs);
  if (typeof timer.unref === "function") timer.unref();

  return {
    capture,
    flush,
    metrics: () => ({ ...metrics, queued: queue.length }),
    close: async ({ flushTimeoutMs = 1500 } = {}) => {
      if (closing || closed) return;
      closing = true;
      clearInterval(timer);
      if (retryTimer) clearTimeout(retryTimer);
      retryTimer = null;
      const timeout = Math.max(0, Math.min(Number(flushTimeoutMs) || 0, 5000));
      const deadline = Date.now() + timeout;
      while ((queue.length > 0 || activeFlush) && Date.now() < deadline) {
        const operation = activeFlush || flush();
        const remaining = Math.max(1, deadline - Date.now());
        await settleOrTimeout(operation, remaining);
      }
      closed = true;
      if (activeController) activeController.abort();
      if (queue.length > 0) {
        metrics.discarded += queue.length;
        queue = [];
        report("shutdown_queue_discarded");
      }
      if (activeFlush) await settleOrTimeout(activeFlush, 100);
    },
    _safeRoute: safeRoute
  };
}

exports.VERSION = VERSION;
exports.createAgent = createAgent;
exports.maskIp = maskIp;
exports.safeRoute = safeRoute;
