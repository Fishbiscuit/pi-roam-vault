import assert from "node:assert/strict";
import { createConnection } from "node:net";
import { request } from "node:http";
import { lstat, mkdtemp, readFile, realpath, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { startRelay } from "./codex-relay.mjs";

const root = await mkdtemp(join(await realpath(tmpdir()), "roam-relay-hardening-"));
const model = "gpt-6-luna";
const body = JSON.stringify({
  model, stream: true, store: false,
  input: [{ role: "user", content: "Read the public fixture." }],
  tools: [{ type: "function", name: "read" }],
});
const answer = { kind: "answer", text: "Offline fixture.", tool: "", argumentsJson: "" };

async function fixture(name, decide, ttl = 30) {
  const registry = join(root, name);
  const relay = await startRelay({ registry, model, ttl, decide });
  const { token } = JSON.parse(await readFile(registry, "utf8"));
  const host = "127.0.0.1:" + relay.port;
  const open = ({ authority = host, auth = ["Bearer " + token], origin, type = ["application/json"],
                  additional = [], payload = body, path = "/v1/responses", method = "POST" } = {}) => {
    const headers = [
      "Host", authority,
      "Connection", "close",
      ...auth.flatMap(value => ["Authorization", value]),
      ...type.flatMap(value => ["Content-Type", value]),
      ...(origin !== undefined ? ["Origin", origin] : []),
      ...additional,
    ];
    const req = request({ hostname: "127.0.0.1", port: relay.port, path, method, headers,
      signal: AbortSignal.timeout(5000) });
    const result = new Promise((resolve, reject) => {
      req.once("error", reject);
      req.once("response", res => {
        res.once("error", reject);
        const chunks = [];
        res.on("data", chunk => chunks.push(chunk));
        res.once("end", () => resolve({ status: res.statusCode, body: Buffer.concat(chunks).toString() }));
      });
    });
    req.end(payload);
    return { req, result };
  };
  return { relay, registry, open, send: options => open(options).result };
}

const relays = [];
const sockets = [];
try {
  let decisions = 0;
  const transport = await fixture("transport.json", async () => { decisions++; return answer; });
  relays.push(transport.relay);
  for (const [options, expected] of [
    [{ authority: "localhost:" + transport.relay.port }, 403],
    [{ additional: ["Host", "127.0.0.1:" + transport.relay.port] }, 403],
    [{ origin: "https://example.invalid" }, 403],
    [{ origin: "null" }, 403],
    [{ auth: [] }, 401],
    [{ auth: ["Bearer " + "0".repeat(64)] }, 401],
    [{ additional: ["Authorization", "Bearer " + "0".repeat(64)] }, 401],
    [{ path: "/v1/responses?unexpected=1" }, 403],
    [{ method: "GET" }, 403],
    [{ type: ["application/json", "application/json"] }, 400],
    [{ type: ["application/json+other"] }, 400],
    [{ type: ["application/json, application/json"] }, 400],
    [{ type: ["application/json; charset=latin-1"] }, 400],
    [{ additional: ["Content-Encoding", "gzip"] }, 400],
    [{ payload: "{" }, 400],
    [{ payload: Buffer.from([0xff]) }, 400],
    [{ additional: ["Content-Length", "1048577"], payload: "" }, 413],
    [{ additional: ["Transfer-Encoding", "chunked"], payload: Buffer.alloc(1048577, 0x20) }, 413],
  ]) assert.equal((await transport.send(options)).status, expected);
  assert.equal(decisions, 0);

  const valid = await transport.send({ type: ['application/json; charset="UTF-8"'] });
  assert.equal(valid.status, 200);
  assert.match(valid.body, /Offline fixture/);
  assert.equal(decisions, 1);
  for (let i = 0; i < 16; i++) {
    const socket = createConnection({ host: "127.0.0.1", port: transport.relay.port });
    socket.on("error", () => {});
    sockets.push(socket);
    await new Promise(resolve => socket.once("connect", resolve));
  }
  await assert.rejects(transport.send());
  const closed = sockets.map(socket => new Promise(resolve => socket.once("close", resolve)));
  await transport.relay.close();
  await Promise.all(closed);
  await assert.rejects(lstat(transport.registry), { code: "ENOENT" });
  assert.equal(decisions, 1);

  for (const event of ["disconnect", "shutdown", "expiry"]) {
    const started = Promise.withResolvers();
    const aborted = Promise.withResolvers();
    const active = await fixture(event + ".json", async (_input, signal) => {
      started.resolve();
      await new Promise(resolve => signal.addEventListener("abort", resolve, { once: true }));
      aborted.resolve(signal.aborted);
      return answer;
    }, event === "expiry" ? 2 : 30);
    relays.push(active.relay);
    const { req, result } = active.open();
    const failure = event === "expiry"
      ? result.then(response => assert.equal(response.status, 502), error => assert.equal(error.code, "ECONNRESET"))
      : assert.rejects(result, { code: "ECONNRESET" });
    await started.promise;
    if (event === "disconnect") req.destroy();
    if (event === "shutdown") await active.relay.close();
    await failure;
    assert.equal(await aborted.promise, true);
    await active.relay.close();
    await assert.rejects(lstat(active.registry), { code: "ENOENT" });
  }
  console.log("Loopback relay checks passed for request validation, size and connection limits, cancellation, and cleanup.");
} finally {
  for (const socket of sockets) socket.destroy();
  await Promise.all(relays.map(relay => relay.close()));
  await rm(root, { recursive: true, force: true });
}
