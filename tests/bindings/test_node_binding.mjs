import assert from "node:assert/strict";
import http from "node:http";
import { createRequire } from "node:module";
import { Worker, isMainThread, parentPort } from "node:worker_threads";
import { fileURLToPath } from "node:url";

if (!isMainThread) {
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const body = Buffer.concat(chunks);
      res.writeHead(req.method === "POST" ? 201 : 200, { "Content-Type": "text/plain" });
      res.end(
        req.method === "POST"
          ? `node-post:${body.toString()}`
          : `node-get:${req.url}:${req.headers["user-agent"]}`
      );
    });
  });
  server.listen(0, "127.0.0.1", () => {
    parentPort.postMessage({ type: "ready", port: server.address().port });
  });
  parentPort.on("message", (msg) => {
    if (msg === "stop") {
      server.closeAllConnections();
      server.close(() => process.exit(0));
    }
  });
} else {
  const require = createRequire(import.meta.url);
  const { PaxClient } = require("../../bindings/node");

  const worker = new Worker(fileURLToPath(import.meta.url));
  const port = await new Promise((resolve, reject) => {
    worker.once("message", (m) => resolve(m.port));
    worker.once("error", reject);
  });

  const base = `http://127.0.0.1:${port}`;
  const client = new PaxClient();
  try {
    const caps = client.capabilities();
    assert.ok(caps.curl_version);

    const r1 = client.get(`${base}/check`);
    assert.equal(r1.ok, true);
    assert.equal(r1.httpStatus, 200);
    assert.ok(r1.text.startsWith("node-get:/check:pax/"));
    assert.ok(Array.isArray(r1.executionGraph.nodes));

    const r2 = client.post(`${base}/submit`, { body: "abc123" });
    assert.equal(r2.ok, true);
    assert.equal(r2.httpStatus, 201);
    assert.equal(r2.text, "node-post:abc123");

    console.log("Node.js binding shared-core test PASSED");
  } finally {
    client.close();
    worker.postMessage("stop");
    await worker.terminate();
  }
}
