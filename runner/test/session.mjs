/** An actual Pi RPC conversation across three private work directories. */
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { once } from "node:events";
import { cp, mkdir, mkdtemp, readFile, realpath, rm } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable } from "node:stream";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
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

async function checkParserConversation(upstream) {
  // Each turn sees a different copy directory, as in the guest broker.
  const first = join(workspaceRoot, "parser-first");
  const second = join(workspaceRoot, "parser-second");
  const archive = join(workspaceRoot, "parser-session");
  await mkdir(archive, { mode: 0o700 });
  const execute = promisify(execFile);
  const env = { PATH: "/usr/bin:/bin:/usr/sbin:/sbin", TMPDIR: workspaceRoot,
    ROAM_PI_SESSION_DIR: archive, LANG: "C.UTF-8" };
  const timeout = 75_000;
  await execute("/usr/bin/python3", ["-I", "-B",
    fileURLToPath(new URL("../../test/real_project.py", import.meta.url)), upstream, first], { env, timeout });
  const offline = fileURLToPath(new URL("../offline.mjs", import.meta.url));
  const runOffline = async (project, followup) => {
    const { stdout } = await execute(process.execPath, [offline, process.argv[2], project], {
      env: { ...env, ...(followup ? { ROAM_PI_FOLLOWUP: "1" } : {}) }, timeout,
    });
    return JSON.parse(stdout);
  };
  const initial = await runOffline(first, false);
  assert.deepEqual(initial.tests, [2, 3, 4]);
  assert.deepEqual(initial.tools, ["bash", "read", "edit", "bash", "edit", "bash"]);
  assert.equal(initial.turnCount, 1);
  assert.equal(initial.continued, false);
  assert.equal(initial.sha256, "32b4970aa0d5bb2269587110c170579acdcde682728521085dd5192b8a136e70");
  await cp(first, second, { recursive: true });
  const resumed = await runOffline(second, true);
  assert.deepEqual(resumed.tests, [4, 4]);
  assert.deepEqual(resumed.tools, ["read", "bash", "edit", "bash"]);
  assert.equal(resumed.turnCount, 2);
  assert.equal(resumed.continued, true);
  assert.equal(resumed.sha256, "e512ae61901718251be8aff0f9b9dc1e73ae203a9cd347bcec7b8d2dbe9411ab");
  console.log(JSON.stringify({ fixture: "pinned public activity parser", platform: resumed.platform,
    firstPasses: initial.tests, resumedPasses: resumed.tests,
    firstSha256: initial.sha256, resumedSha256: resumed.sha256 }));
}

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
  if (process.env.AI_VAULT_TEST_UPSTREAM) await checkParserConversation(process.env.AI_VAULT_TEST_UPSTREAM);
} catch (error) {
  throw testError || error;
} finally {
  server.closeAllConnections();
  await new Promise((done) => server.close(done));
  await rm(workspaceRoot, { recursive: true, force: true });
}
