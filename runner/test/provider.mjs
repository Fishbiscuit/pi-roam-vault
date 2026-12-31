import assert from "node:assert/strict";
import { createServer } from "node:http";
import { once } from "node:events";
import { Readable } from "node:stream";
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { realpath } from "node:fs/promises";
import { fixtures, answer } from "./fixtures.mjs";
import { run } from "../provider.mjs";

export async function verifyProviders(upstream, execute, names = Object.keys(fixtures)) {
  const selected = Object.fromEntries(names.map((name) => [name, fixtures[name]]));
  const key = "ai_cap_" + "0".repeat(48);
  const testHome = await mkdtemp(join(tmpdir(), "roam-pi-proxy-test-"));
  let proxy;
  let requestError;
  const requests = new Map();
  const server = createServer(async (req, res) => {
    try {
      const url = new URL(req.url, "http://127.0.0.1");
      const route = Object.entries(selected).find(([, f]) => f.apiPath === url.pathname);
      assert.ok(route, "Unexpected upstream route");
      const [name, f] = route;
      assert.equal(req.method, "POST");
      assert.equal(url.pathname, f.apiPath);
      assert.equal(url.searchParams.has("key"), false);
      assert.equal(req.headers[f.auth.header], f.auth.prefix + "fixture-" + name);
      assert.ok(!JSON.stringify(req.headers).includes(key), "Proxy forwarded guest capability");
      let body = "";
      for await (const chunk of req) {
        body += chunk;
        assert.ok(body.length <= 256 * 1024);
      }
      assert.ok(!body.includes(key), "Proxy forwarded capability in fixture request body");
      const data = JSON.parse(body);
      if (f.requestModel) {
        assert.equal(data.model, f.model);
        assert.equal(data.stream, true);
      }
      const history = data.input ?? data.messages ?? data.contents;
      assert.match(JSON.stringify(history), /Run the requested local command/);
      const received = requests.get(name) ?? 0;
      assert.ok(received < 2);
      requests.set(name, received + 1);
      const followup = Boolean(received);
      if (followup) assert.match(JSON.stringify(history), /validated/);
      res.writeHead(200, { "Content-Type": "text/event-stream" });
      for (const entry of f.format(f.model, followup)) {
        const event = f.events ? "event: " + entry.type + "\n" : "";
        res.write(event + "data: " + JSON.stringify(entry) + "\n\n");
      }
      res.end(f.done ? "data: [DONE]\n\n" : "");
    } catch (error) {
      requestError = error;
      if (!res.headersSent) res.writeHead(400);
      res.end();
    }
  });

  try {
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    const port = server.address().port;
    proxy = spawn("python3", ["-I", "-B", fileURLToPath(new URL("./loopback.py", import.meta.url)), upstream, String(port)], {
      cwd: testHome, stdio: ["pipe", "pipe", "inherit"],
      env: { HOME: testHome, PATH: process.env.PATH, TMPDIR: testHome },
      signal: AbortSignal.timeout(120_000),
    });
    const proxyLines = createInterface({ input: proxy.stdout });
    const ready = await Promise.race([once(proxyLines, "line"), once(proxy, "exit")]);
    proxyLines.close();
    assert.match(ready[0], /^[0-9]{1,5}$/);
    const address = "http://127.0.0.1:" + Number(ready[0]);
    const denied = await fetch(address + "/openai/v1/denied", {
      headers: { Authorization: "Bearer " + key }, signal: AbortSignal.timeout(3000),
    });
    assert.equal(denied.status, 403);
    assert.equal((await denied.json()).error, "route_not_allowed");
    const invalid = await fetch(address + "/openai/v1/responses", {
      method: "POST", headers: { Authorization: "Bearer invalid-test-token" }, body: "{}",
      signal: AbortSignal.timeout(3000),
    });
    assert.equal(invalid.status, 401);
    await invalid.arrayBuffer();
    console.log("Loopback fixture ports", port, Number(ready[0]));
    const outcomes = await execute({ port: Number(ready[0]), key, fixtures: selected });
    assert.ok(outcomes && typeof outcomes === "object");
    const results = [];
    for (const name of names) {
      const receipt = outcomes[name];
      assert.equal(requests.get(name), 2);
      assert.equal(receipt.summary, answer);
      assert.deepEqual(receipt.tools, [{ name: "bash", error: false }]);
      results.push({ provider: name, requests: 2, ...receipt });
    }
    return { results, ports: { fixture: port, proxy: Number(ready[0]) }, denied: 403, invalid: 401 };
  } catch (error) {
    throw requestError || error;
  } finally {
    if (proxy && proxy.exitCode === null && proxy.signalCode === null) {
      const done = once(proxy, "close");
      proxy.stdin.end();
      await done;
    }
    server.closeAllConnections();
    await new Promise((done) => server.close(done));
    await rm(testHome, { recursive: true, force: true });
  }
}

async function main(){
  const [trustedPackage, disposableProject, upstream] = process.argv.slice(2);
  assert.ok(trustedPackage && disposableProject && upstream,
    "Supply the trusted Pi package, disposable project and pinned AI Vault checkout");
  const report = await verifyProviders(upstream, async ({ port, key }) => {
    const prompt = () => Readable.from([Buffer.from("Run the requested local command.")]);
    await assert.rejects(run(trustedPackage, disposableProject, "openai", fixtures.openai.model, prompt(), {
      OPENAI_BASE_URL: "http://192.0.2.1/openai/v1", OPENAI_API_KEY: key,
    }));
    const results = {};
    for (const [name, f] of Object.entries(fixtures)) {
      results[name] = await run(trustedPackage, disposableProject, name, f.model, prompt(),
        { [f.urlName]: "http://127.0.0.1:" + port + f.prefix, [f.keyName]: key });
    }
    return results;
  });
  for (const receipt of report.results) console.log(JSON.stringify(receipt));
}
if (process.argv[1] && await realpath(process.argv[1]) === fileURLToPath(import.meta.url)) await main();
