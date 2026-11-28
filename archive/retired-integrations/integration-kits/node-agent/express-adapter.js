"use strict";

const {
  installResponseSizeCounter,
  shouldExclude,
  pathOnly,
  measureStart,
  elapsedMs
} = require("./http-utils");

function createExpressMiddleware(agent, options = {}) {
  const excludes = ["/health", "/healthz", "/ready", "/live", ...(options.excludePaths || [])];
  return function qroSentinelMiddleware(request, response, next) {
    const pathname = pathOnly(request.originalUrl || request.url);
    if (shouldExclude(pathname, excludes)) return next();

    const started = measureStart();
    const responseSize = installResponseSizeCounter(response);
    response.once("finish", () => {
      const route = request.route && request.route.path
        ? `${request.baseUrl || ""}${request.route.path}`
        : pathname.split("/").map((segment) => segment ? ":segment" : "").join("/");
      agent.capture({
        httpMethod: request.method,
        route,
        routeIsTemplate: Boolean(request.route && request.route.path),
        statusCode: response.statusCode,
        durationMs: elapsedMs(started),
        responseSize: responseSize(),
        remoteAddress: request.socket && request.socket.remoteAddress,
        forwardedFor: request.headers["x-forwarded-for"],
        userAgent: request.headers["user-agent"]
      });
    });
    next();
  };
}

exports.createExpressMiddleware = createExpressMiddleware;
