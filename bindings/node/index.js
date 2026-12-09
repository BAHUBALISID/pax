"use strict";

const fs = require("node:fs");
const path = require("node:path");

function loadNativeAddon() {
  const repoRoot = path.resolve(__dirname, "..", "..");
  const candidates = [
    process.env.PAX_NODE_ADDON,
    path.join(repoRoot, "build", "pax_node.node"),
    path.join(repoRoot, "bindings", "node", "build", "Release", "pax_node.node")
  ].filter(Boolean);

  for (const p of candidates) {
    if (fs.existsSync(p)) {
      return require(p);
    }
  }
  throw new Error(
    "Native PAX Node.js N-API addon (pax_node.node) not built. Run CMake with node_api.h or npm run build."
  );
}

class PaxClient {
  constructor() {
    const addon = loadNativeAddon();
    this._native = new addon.NativePaxClient();
  }

  capabilities() {
    return JSON.parse(this._native.capabilitiesJson());
  }

  close() {
    this._native.close();
  }

  request(method, url, options = {}) {
    const raw = this._native.executeRaw(url, method, options);
    return {
      ok: raw.statusCode === 0,
      statusCode: raw.statusCode,
      httpStatus: raw.httpStatus,
      effectiveUrl: raw.effectiveUrl,
      httpVersion: raw.httpVersion,
      errorMessage: raw.errorMessage,
      body: raw.body,
      text: raw.body.toString("utf8"),
      json() {
        return JSON.parse(this.text);
      },
      executionGraph: JSON.parse(raw.executionGraphJson),
      diagnostics: JSON.parse(raw.diagnosticsJson)
    };
  }

  get(url, options = {}) {
    return this.request("GET", url, options);
  }

  post(url, options = {}) {
    return this.request("POST", url, options);
  }
}

module.exports = { PaxClient };
