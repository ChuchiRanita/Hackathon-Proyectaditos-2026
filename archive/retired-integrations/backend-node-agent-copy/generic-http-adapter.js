"use strict";

const {
  installResponseSizeCounter,
  shouldExclude,
  pathOnly,
  measureStart,
  elapsedMs
} = require("./http-utils");

function createHttpHandler(handler, agent, options = {}) {
  const excludes = ["/health", "/healthz", "/ready", "/live", ...(options.excludePaths || [])];
  return function qroSentinelHttpHandler(request, response) {
    const pathname = pathOnly(request.url);
    if (shouldExclude(pathname, excludes)) return handler(request, response);

    const started = measureStart();
    const responseSize = installResponseSizeCounter(response);
    response.once("finish", () => {
      agent.capture({
        httpMethod: request.method,
        route: typeof options.routeResolver === "function"
          ? options.routeResolver(request)
          : pathname.split("/").map((segment) => segment ? ":segment" : "").join("/"),
        routeIsTemplate: typeof options.routeResolver === "function",
        statusCode: response.statusCode,
        durationMs: elapsedMs(started),
        responseSize: responseSize(),
        remoteAddress: request.socket && request.socket.remoteAddress,
        forwardedFor: request.headers["x-forwarded-for"],
        userAgent: request.headers["user-agent"]
      });
    });
    return handler(request, response);
  };
}

exports.createHttpHandler = createHttpHandler;
