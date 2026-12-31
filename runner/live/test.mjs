/** Test the relay transport and one guest tool loop without signing in or contacting a live model. */
import assert from "node:assert/strict";
import { once } from "node:events";
import { lstat, mkdir, mkdtemp, readFile, realpath, rm } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable } from "node:stream";
import { run } from "../provider.mjs";
import { startRelay } from "./codex-relay.mjs";

const [piPackage] = process.argv.slice(2);
assert.ok(piPackage);
const root = await mkdtemp(join(await realpath(tmpdir()), "roam-pi-relay-test-"));
const workdir = join(root, "project");
await mkdir(workdir, { mode: 0o700 });
const registry = join(root, "relay.json");
const guestCapability = "ai_cap_" + "a".repeat(48);
const model = "gpt-6-luna";
let relay;
let bridge;
let calls = 0;
try {
  relay = await startRelay({ registry, model, decide: async (request) => {
    const requestBody = JSON.stringify(request);
    assert.match(requestBody, /Relay tool fixture/);
    if (++calls === 1) return { kind: "tool", tool: "bash", text: "",
      argumentsJson: JSON.stringify({ command: "printf relayed", timeout: 8 }) };
    assert.match(requestBody, /relayed/);
    return { kind: "answer", tool: "", text: "Verified the relay fixture tool.", argumentsJson: "" };
  } });
  const data = JSON.parse(await readFile(registry, "utf8"));
  assert.match(data.token, /^[a-f0-9]{64}$/);
  assert.equal((await lstat(registry)).mode & 0o777, 0o600);
  assert.equal(data.port, relay.port);
  assert.ok(data.expiry > Date.now() / 1000 && data.expiry < Date.now() / 1000 + 3600);
  const base = "http://127.0.0.1:" + data.port;
  for (const [path, capability, expected] of [
    ["/v1/responses", "bad", 401], ["/other", data.token, 403], ["/v1/responses", data.token, 400],
  ]) {
    const refusal = await fetch(base + path, { method: "POST", headers: { Authorization: "Bearer " + capability,
      "Content-Type": "application/json" }, body: "{}", signal: AbortSignal.timeout(3000) });
    assert.equal(refusal.status, expected);
    await refusal.arrayBuffer();
  }
  assert.equal(calls, 0);
  bridge = createServer(async (req, res) => {
    try {
      assert.equal(req.url, "/openai/v1/responses");
      assert.equal(req.headers.authorization, "Bearer " + guestCapability);
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      const response = await fetch(base + "/v1/responses", {
        method: "POST", headers: { Authorization: "Bearer " + data.token, "Content-Type": "application/json" },
        body: Buffer.concat(chunks), signal: AbortSignal.timeout(3000),
      });
      res.writeHead(response.status, { "Content-Type": response.headers.get("content-type") });
      res.end(await response.text());
    } catch {
      if (!res.headersSent) res.writeHead(500);
      res.end();
    }
  });
  bridge.listen(0, "127.0.0.1");
  await once(bridge, "listening");
  const receipt = await run(piPackage, workdir, "openai", model, Readable.from([Buffer.from("Relay tool fixture")]), {
    OPENAI_BASE_URL: "http://127.0.0.1:" + bridge.address().port + "/openai/v1", OPENAI_API_KEY: guestCapability,
  });
  assert.equal(calls, 2);
  assert.equal(receipt.summary, "Verified the relay fixture tool.");
  assert.deepEqual(receipt.tools, [{ name: "bash", error: false }]);
  await relay.close();
  await assert.rejects(lstat(registry), { code: "ENOENT" });
  console.log(JSON.stringify({ relayPort: data.port, bridgePort: bridge.address().port, nativeTool: receipt.tools,
    requests: calls, refusedStatuses: [401, 403, 400], registryRemoved: true }));
} finally {
  if (bridge) {
    bridge.closeAllConnections();
    await new Promise((done) => bridge.close(done));
  }
  await relay?.close();
  await rm(root, { recursive: true, force: true });
}
