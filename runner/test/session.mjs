/** An actual Pi RPC conversation across three private work directories. */
import assert from "node:assert/strict";
import { once } from "node:events";
import { mkdir, mkdtemp, readFile, realpath, rm } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable } from "node:stream";
import { run } from "../provider.mjs";

assert.ok(process.argv[2], "Supply the trusted local Pi package root");
const workspaceRoot = await realpath(await mkdtemp(join(tmpdir(), "roam-pi-conversation-test-")));
const sessionDir = join(workspaceRoot, "session");
await mkdir(sessionDir, { mode: 0o700 });
const model = "fixture-continuation";
const prompt = (n) => "Keep the coding context for conversation turn " + n;
const answer = (n) => "Finished private conversation turn " + n;
const capability = (n) => "ai_cap_" + String(n).repeat(48);
function messageText(message) {
  return typeof message.content === "string" ? message.content
    : message.content.filter((part) => part.type === "text").map((part) => part.text).join("");
}
let turn;
let testError;
const server = createServer(async (req, res) => {
  try {
    assert.equal(req.method, "POST");
    assert.equal(req.url, "/ollama/v1/chat/completions");
    assert.equal(req.headers.authorization, "Bearer " + capability(turn));
    let raw = "";
    for await (const chunk of req) raw += chunk;
    assert.doesNotMatch(raw, /ai_cap_[\da-f]{48}/);
    const { messages, stream, model: requestedModel } = JSON.parse(raw);
    assert.equal(stream, true);
    assert.equal(requestedModel, model);
    const prompts = messages.filter((message) => message.role === "user").map(messageText);
    assert.deepEqual(prompts, Array.from({ length: turn }, (_, index) => prompt(index + 1)));
    const previous = messages.filter((message) => message.role === "assistant").map(messageText);
    assert.deepEqual(previous, Array.from({ length: turn - 1 }, (_, index) => answer(index + 1) + " [filtered]"));
    // Deliberately echo the fixture's fake capability to verify that redaction
    // applies to both the returned summary and resumed provider history.
    const response = { id: "chatcmpl_" + turn, object: "chat.completion.chunk", model,
      created: Math.floor(Date.now() / 1000), choices: [{ index: 0,
        delta: { role: "assistant", content: answer(turn) + " " + capability(turn) }, finish_reason: "stop" }] };
    res.writeHead(200, { "Content-Type": "text/event-stream" });
    res.end("data: " + JSON.stringify(response) + "\n\ndata: [DONE]\n\n");
  } catch (error) {
    testError = error;
    if (!res.headersSent) res.writeHead(400);
    res.end();
  }
});

try {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  let sessionId;
  for (turn = 1; turn <= 3; turn += 1) {
    const cwd = join(workspaceRoot, "project-" + turn);
    await mkdir(cwd, { mode: 0o700 });
    const receipt = await run(process.argv[2], cwd, "ollama", model,
      Readable.from([Buffer.from(prompt(turn))]), {
        OLLAMA_BASE_URL: "http://127.0.0.1:" + server.address().port + "/ollama/v1",
        OLLAMA_API_KEY: capability(turn), ROAM_PI_SESSION_DIR: sessionDir,
      });
    assert.equal(receipt.turnCount, turn);
    assert.equal(receipt.continued, turn > 1);
    assert.equal(receipt.summary, answer(turn) + " [filtered]");
    const transcript = await readFile(join(sessionDir, "session.jsonl"), "utf8");
    assert.doesNotMatch(transcript, /ai_cap_[\da-f]{48}/);
    const header = JSON.parse(transcript.split("\n")[0]);
    assert.equal(header.cwd, await realpath(cwd));
    if (sessionId) assert.equal(header.id, sessionId);
    sessionId = header.id;
  }
  console.log(JSON.stringify({ provider: "Ollama-compatible local fixture", turns: 3, contextRetained: true,
    privateCapabilitiesFiltered: true, fixturePort: server.address().port }));
} catch (error) {
  throw testError || error;
} finally {
  server.closeAllConnections();
  await new Promise((done) => server.close(done));
  await rm(workspaceRoot, { recursive: true, force: true });
}
