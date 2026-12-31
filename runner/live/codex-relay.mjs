/** Owner-started loopback-only relay for the live public-project integration trial. */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomBytes, timingSafeEqual } from "node:crypto";
import { once } from "node:events";
import { lstat, mkdtemp, open, readFile, realpath, rm, unlink } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { dirname, isAbsolute, join } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { checkDecision, checkInput, validateClient } from "./protocol.mjs";
import { nativeTurn } from "./isolated.mjs";

const options = ["gpt-5.3-codex", "gpt-6-luna"];
const maxBody = 1024 * 1024;
const jsonContentType = /^application\/json(?:[ \t]*;[ \t]*charset[ \t]*=[ \t]*(?:utf-8|"utf-8"))?[ \t]*$/i;
class BodyTooLarge extends Error {}
function constantTimeAuth(header, token) {
  if (typeof header !== "string" || !/^Bearer [a-f0-9]{64}$/.test(header)) return false;
  return timingSafeEqual(Buffer.from(header.slice(7)), Buffer.from(token));
}

export function sse(res, streamId, model, decision) {
  const { kind, text, tool, argumentsJson } = decision;
  const itemID = kind === "tool" ? "fc_" + streamId : "msg_" + streamId;
  const item = kind === "tool"
    ? { type: "function_call", id: itemID, call_id: "call_" + streamId, name: tool, arguments: argumentsJson, status: "completed" }
    : { type: "message", id: itemID, role: "assistant", status: "completed",
      content: [{ type: "output_text", text, annotations: [] }] };
  const response = { id: "resp_" + streamId, object: "response", created_at: Math.floor(Date.now() / 1000),
    model, status: "completed", output: [item] };
  const pending = { ...item, status: "in_progress" };
  if (kind === "tool") pending.arguments = "";
  else pending.content = [];
  const itemEvent = { output_index: 0, item_id: itemID };
  const contentEvent = { ...itemEvent, content_index: 0 };
  const output = kind === "tool"
    ? [
      { ...itemEvent, type: "response.function_call_arguments.delta", delta: argumentsJson },
      { ...itemEvent, type: "response.function_call_arguments.done", arguments: argumentsJson },
    ]
    : [
      { ...contentEvent, type: "response.content_part.added", part: { ...item.content[0], text: "" } },
      { ...contentEvent, type: "response.output_text.delta", delta: text },
      { ...contentEvent, type: "response.output_text.done", text },
      { ...contentEvent, type: "response.content_part.done", part: item.content[0] },
    ];
  const frames = [
    { type: "response.created", response: { ...response, status: "in_progress", output: [] } },
    { type: "response.output_item.added", output_index: 0, item: pending },
    ...output,
    { type: "response.output_item.done", output_index: 0, item },
    { type: "response.completed", response: { ...response, usage: { input_tokens: 0, input_tokens_details: { cached_tokens: 0 }, output_tokens: 0,
      output_tokens_details: { reasoning_tokens: 0 }, total_tokens: 0 } } },
  ].map((frame, sequence_number) => ({ ...frame, sequence_number }));
  res.writeHead(200, { "Content-Type": "text/event-stream", "Cache-Control": "no-store" });
  res.end(frames.map((frame) => "event: " + frame.type + "\ndata: " + JSON.stringify(frame) + "\n\n").join(""));
}

export async function readInput(req) {
  const types = req.headersDistinct["content-type"] ?? [];
  assert.ok(types.length === 1 && jsonContentType.test(types[0]));
  assert.ok(req.headers["content-encoding"] === undefined);
  if (Number(req.headers["content-length"]) > maxBody) throw new BodyTooLarge();
  let size = 0;
  const chunks = [];
  for await (const chunk of req.iterator({ destroyOnReturn: false })) {
    size += chunk.length;
    if (size > maxBody) throw new BodyTooLarge();
    chunks.push(chunk);
  }
  return JSON.parse(new TextDecoder("utf8", { fatal: true }).decode(Buffer.concat(chunks)));
}

export async function startRelay({ registry, model, decide, ttl = 600, limit = 12, client = "pi" }) {
  validateClient(client);
  assert.ok(Number.isSafeInteger(limit) && limit > 0 && limit <= 64);
  assert.ok(options.includes(model) && isAbsolute(registry) && Number.isInteger(ttl) && ttl > 0 && ttl < 3600);
  const parent = dirname(registry);
  const folder = await lstat(parent);
  assert.ok(folder.isDirectory() && folder.uid === process.getuid() && !(folder.mode & 0o077));
  assert.equal(await realpath(parent), parent);
  const token = randomBytes(32).toString("hex");
  const expiry = Math.floor(Date.now() / 1000) + ttl;
  let requests = 0;
  let titleRequests = 0;
  let pendingBodies = 0;
  let active = false;
  let ownerStat;
  let closePromise;
  let timer;
  const pending = new AbortController();
  const server = createServer({
    requestTimeout: 15_000, headersTimeout: 5_000,
    connectionsCheckingInterval: 1000, maxHeaderSize: 8192,
  }, async (req, res) => {
    const reject = (status, message = "Relay request refused") => {
      if (res.destroyed) return;
      if (!res.headersSent) res.writeHead(status, {
        "Content-Type": "application/json", "Cache-Control": "no-store", "Connection": "close",
      });
      res.end(JSON.stringify({ error: { message } }));
    };
    const headers = req.headersDistinct;
    if (headers.host?.length !== 1 || headers.host[0] !== `127.0.0.1:${server.address()?.port}` ||
        headers.origin !== undefined) return reject(403);
    if (headers.authorization?.length !== 1 || !constantTimeAuth(headers.authorization[0], token)) return reject(401);
    if (req.url !== "/v1/responses" || req.method !== "POST") return reject(403);
    if (pendingBodies >= 4 || Date.now() >= expiry * 1000) return reject(429);
    let input;
    pendingBodies += 1;
    try { input = checkInput(await readInput(req), model, client); }
    catch (error) { return reject(error instanceof BodyTooLarge ? 413 : 400); }
    finally { pendingBodies -= 1; }
    if (Date.now() >= expiry * 1000) return reject(429);
    if (input.auxiliaryTitle) {
      if (titleRequests >= 12) return reject(429);
      titleRequests += 1;
      return sse(res, randomBytes(8).toString("hex"), model,
        { kind: "answer", text: input.auxiliaryTitle, tool: "", argumentsJson: "" });
    }
    if (active || requests >= limit) return reject(429);
    active = true;
    const disconnected = new AbortController();
    const onClose = () => { if (!res.writableEnded) disconnected.abort(); };
    res.once("close", onClose);
    try {
      const remaining = Math.min(45_000, expiry * 1000 - Date.now());
      if (remaining <= 0) return reject(429);
      const signal = AbortSignal.any([pending.signal, disconnected.signal, AbortSignal.timeout(remaining)]);
      if (res.destroyed) disconnected.abort();
      signal.throwIfAborted();
      requests += 1;
      const streamId=randomBytes(8).toString("hex");
      const choice = await decide(input, signal, streamId);
      signal.throwIfAborted();
      if (Date.now() >= expiry * 1000) return reject(429);
      const decision = checkDecision(choice, input);
      const payload = JSON.stringify(decision);
      assert.ok(!payload.includes(token) && !/ai_cap_[a-f0-9]{48}/i.test(payload));
      if (!res.destroyed) sse(res, streamId, model, decision);
    } catch {
      if (!res.destroyed) reject(502);
    } finally {
      res.off("close", onClose);
      active = false;
    }
  });
  server.maxConnections = 16;
  server.keepAliveTimeout = 2_000;
  server.setTimeout(50_000, (socket) => socket.destroy());
  server.on("upgrade", (_req, socket) => socket.destroy());
  server.on("connect", (_req, socket) => socket.destroy());
  const close = () => closePromise ??= (async () => {
    clearTimeout(timer);
    pending.abort();
    await new Promise((done) => {
      server.close(done);
      server.closeAllConnections();
    });
    if (ownerStat) {
      const info = await lstat(registry).catch(() => null);
      if (info && info.ino === ownerStat.ino && info.dev === ownerStat.dev) await unlink(registry);
    }
  })();
  try {
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    const fd = await open(registry, "wx", 0o600);
    try {
      ownerStat = await fd.stat();
      await fd.writeFile(JSON.stringify({ port: server.address().port, token, model, expiry }) + "\n");
      await fd.sync();
    } finally { await fd.close(); }
    timer = setTimeout(() => { void close().catch(() => {}); }, Math.max(0, expiry * 1000 - Date.now()));
    timer.unref();
    return { port: server.address().port, expiry, close };
  } catch (error) {
    await close();
    throw error;
  }
}

function codexEnvironment() {
  return Object.fromEntries(["HOME", "CODEX_HOME", "USER", "LOGNAME", "PATH", "TMPDIR"]
    .filter((key) => process.env[key]).map((key) => [key, process.env[key]]));
}

async function verifyChatGPTLogin(codex, cwd) {
  const child = spawn(codex, ["login", "status"], {
    cwd, stdio: ["ignore", "pipe", "pipe"], signal: AbortSignal.timeout(4000), env: codexEnvironment(),
  });
  let status = "";
  for (const stream of [child.stdout, child.stderr]) {
    stream.setEncoding("utf8");
    stream.on("data", (text) => {
      status += text;
      if (status.length > 4096) child.kill("SIGKILL");
    });
  }
  const [code] = await once(child, "close");
  assert.equal(code, 0);
  // Fail closed when the CLI selected an API-key login or no login.
  assert.match(status, /^Logged in using ChatGPT\s*$/m);
}

async function main() {
  const { values } = parseArgs({ options: { registry: { type: "string" }, model: { type: "string" },
    codex: { type: "string" }, client: { type: "string", default: "pi" },
    "request-limit": { type: "string", default: "12" }, ttl: { type: "string", default: "600" } } });
  assert.ok(values.registry && options.includes(values.model));
  const codex = values.codex ?? "/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex";
  assert.ok(isAbsolute(codex));
  const executable = await realpath(codex);
  const root = await mkdtemp(join(await realpath(tmpdir()), "roam-pi-live-relay-"));
  const session=nativeTurn({codex:executable,model:values.model,dir:root});
  let relay;
  let timer;
  try {
    await verifyChatGPTLogin(executable, root);
    relay = await startRelay({ registry: values.registry, model: values.model, client: values.client,
      limit: Number(values["request-limit"]), ttl: Number(values.ttl),
      decide: (request, signal, streamId) => session.decide(request, signal, streamId) });
    console.log(JSON.stringify({ ready: true, port: relay.port, model: values.model, expiry: relay.expiry }));
    await new Promise((done) => {
      process.once("SIGTERM", done);
      process.once("SIGINT", done);
      process.once("SIGHUP", done);
      timer = setTimeout(done, Math.max(0, relay.expiry * 1000 - Date.now()));
    });
  } finally {
    clearTimeout(timer);
    await relay?.close();
    await session.close();
    await rm(root, { recursive: true, force: true });
  }
}

if (process.argv[1] && await realpath(process.argv[1]).catch(() => null) === fileURLToPath(import.meta.url)) {
  try { await main(); }
  catch { console.error("Codex relay could not start or finish"); process.exitCode = 1; }
}
