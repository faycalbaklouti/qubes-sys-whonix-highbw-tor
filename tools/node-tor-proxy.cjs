// Preload shim for Node.js 20/22 so global fetch() (undici) honors HTTP_PROXY /
// HTTPS_PROXY / NO_PROXY (e.g. filecoin-pin / FWSS -> tor-http-socks-mux :9156).
//
// Usage (Node 24+ supports NODE_USE_ENV_PROXY=1 natively without this shim):
//   NODE_OPTIONS="--require /path/to/tools/node-tor-proxy.cjs" \
//   HTTP_PROXY=http://127.0.0.1:9156 HTTPS_PROXY=http://127.0.0.1:9156 \
//   NO_PROXY=127.0.0.1,localhost \
//   filecoin-pin add --copies 2 ./dataset.tar
"use strict";

if (process.env.HTTP_PROXY || process.env.HTTPS_PROXY || process.env.http_proxy || process.env.https_proxy) {
  try {
    const undici = require("undici");
    if (undici && typeof undici.EnvHttpProxyAgent === "function" && typeof undici.setGlobalDispatcher === "function") {
      undici.setGlobalDispatcher(new undici.EnvHttpProxyAgent());
    }
  } catch (_) {
    // On Node 24+, set NODE_USE_ENV_PROXY=1 instead of requiring external undici.
  }
}
