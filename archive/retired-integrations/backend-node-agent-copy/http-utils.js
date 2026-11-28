"use strict";

function installResponseSizeCounter(response) {
  let size = 0;
  const originalWrite = response.write;
  const originalEnd = response.end;
  const count = (chunk, encoding) => {
    if (chunk === undefined || chunk === null) return;
    if (Buffer.isBuffer(chunk)) size += chunk.length;
    else if (typeof chunk === "string") size += Buffer.byteLength(chunk, typeof encoding === "string" ? encoding : undefined);
  };
  response.write = function (chunk, encoding, callback) {
    count(chunk, encoding);
    return originalWrite.call(this, chunk, encoding, callback);
  };
  response.end = function (chunk, encoding, callback) {
    count(chunk, encoding);
    return originalEnd.call(this, chunk, encoding, callback);
  };
  return () => size;
}

function shouldExclude(pathname, excludes) {
  if (excludes.some((path) => pathname === path || pathname.startsWith(`${path}/`))) return true;
  return pathname.startsWith("/assets/") ||
    /\.(?:avif|css|gif|ico|jpe?g|js|map|png|svg|webp|woff2?)$/i.test(pathname);
}

function pathOnly(url) {
  return String(url || "/").split(/[?#]/, 1)[0] || "/";
}

function measureStart() {
  return process.hrtime.bigint();
}

function elapsedMs(start) {
  return Number(process.hrtime.bigint() - start) / 1e6;
}

exports.installResponseSizeCounter = installResponseSizeCounter;
exports.shouldExclude = shouldExclude;
exports.pathOnly = pathOnly;
exports.measureStart = measureStart;
exports.elapsedMs = elapsedMs;
