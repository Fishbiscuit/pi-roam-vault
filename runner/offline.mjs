/**
 * Exercise Pi's real coding loop with a scripted OpenAI-compatible provider.
 * The provider listens only on this machine and accepts a disposable token.
 */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { once } from "node:events";
import { mkdir, mkdtemp, readFile, realpath, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { agentSession } from "./provider.mjs";

const target = "bin/ai_vault_activity.py";
const testCommand = "python3 -I -B tests/test_roam.py";
const edits = [
  {
    oldText: '("geminicli|gemini-cli", "Gemini CLI"), ("curl/", "curl")):',
    newText: String.raw`("geminicli|gemini-cli", "Gemini CLI"), (r"\bpi[- ]roam\b", "Pi Roam"), ("curl/", "curl")):`,
  },
  {
    oldText: '"read": {"read", "grep", "glob", "list", "ls",',
    newText: '"read": {"read", "grep", "glob", "find", "list", "ls",',
  },
];

const test = ["bash", { command: testCommand, timeout: 20 }];
const firstSteps = [
  test,
  ["read", { path: target, offset: 117, limit: 68 }],
  ["edit", { path: target, edits: [edits[0]] }],
  test,
  ["edit", { path: target, edits: [edits[1]] }],
  test,
];

const followupEdit = {
  oldText: '"glob", "find", "list", "ls",',
  newText: '"glob", "find", "list", "list_files", "ls",',
};
const followupPrompt = "Continue the activity parser work. Classify list_files as a read tool and verify the existing tests and the new classification.";
const firstPrompt = "Add Pi Roam compatibility to the activity parser. Preserve the tests and run them before and after each edit.";
const firstAnswer = "Updated the activity parser and verified four passing tests.";
const followupVerification = `/usr/bin/python3 -I -B -c 'import sys;sys.path.insert(0,"bin");import ai_vault_activity as a;assert a.describe_tool("list_files",{"path":"src"})==("read","src");print("list_files classification verified")'`;
const followupSteps = [
  ["read", { path: target, offset: 117, limit: 68 }],
  test,
  ["edit", { path: target, edits: [followupEdit] }],
  ["bash", { command: testCommand + " && " + followupVerification, timeout: 20 }],
];
const model = "vault-offline-script";
const textFrom = (content) =>
  typeof content === "string" ? content
    : (content ?? []).filter((part) => part.type === "text").map((part) => part.text).join("\n");
function observeTests(text) {
  assert.match(text, /Ran 4 tests/);
  if (text.includes("FAILED (failures=2)")) return 2;
  if (text.includes("FAILED (failures=1)")) return 3;
  assert.match(text, /^OK\s*$/m);
  return 4;
}

function verifyEvents(events, steps, expectedTests, followup) {
  const end = events.filter((event) => event.type === "tool_execution_end");
  assert.deepEqual(end.map((event) => event.toolName), steps.map(([name]) => name));
  const tests = [];
  for (const event of end) {
    const text = textFrom(event.result?.content);
    if (event.toolName === "bash") {
      const count = observeTests(text);
      tests.push(count);
      assert.equal(event.isError, count !== 4);
    } else {
      assert.equal(event.isError, false);
      if (event.toolName === "read") assert.match(text, /def agent_name/);
    }
  }
  assert.deepEqual(tests, expectedTests);
  if (followup) assert.match(textFrom(end.at(-1).result?.content), /list_files classification verified/);
  assert.ok(events.some((event) => event.type === "agent_settled" && event.aborted === false));
  return { tools: end.map(({ toolName }) => toolName), tests };
}

async function run(packageRoot, project, debugOutput) {
  const workspace = await realpath(project);
  if (process.platform === "linux") {
    assert.equal(process.arch, "arm64");
    assert.match(workspace, /^\/(workspace|tmp\/roam-[a-z0-9_]{8}\/src)$/);
  }
  const before = (await readFile(join(workspace, target))).toString();
  const followup = process.env.ROAM_PI_FOLLOWUP === "1";
  const steps = followup ? followupSteps : firstSteps;
  const expectedTests = followup ? [4, 4] : [2, 3, 4];
  if (followup) for (const change of edits) assert.ok(before.includes(change.newText));
  let expected = before;
  for (const { oldText, newText } of followup ? [followupEdit] : edits) {
    assert.equal(expected.split(oldText).length, 2);
    expected = expected.replace(oldText, newText);
  }
  const checks = ["LICENSE", "README.md", "tests/verify-activity.py", "tests/test_roam.py"];
  const originals = await Promise.all(checks.map((path) => readFile(join(workspace, path))));
  const pkg = JSON.parse(await readFile(join(packageRoot, "package.json"), "utf8"));
  assert.equal(pkg.name, "@earendil-works/pi-coding-agent");
  assert.equal(pkg.version, "1.10.0");
  const config = await mkdtemp(join(tmpdir(), "roam-vault-pi-"));
  const token = randomBytes(20).toString("hex");
  const command = join(packageRoot, "dist", "bundle", "cli.js");
  const waiter = { calls: 0, error: undefined };
  const server = createServer(async (request, response) => {
    try {
      assert.equal(request.method, "POST");
      assert.equal(request.url, "/v1/chat/completions");
      assert.equal(request.headers.authorization, "Bearer " + token);
      let body = "";
      for await (const chunk of request) {
        body += chunk.toString("utf8");
        assert.ok(body.length < 256 * 1024, "Request exceeds fixture limit");
      }
      const input = JSON.parse(body);
      assert.equal(input.model, model);
      assert.equal(input.stream, true);
      assert.deepEqual(new Set(input.tools.map((item) => item.function.name)), new Set(["read", "edit", "bash"]));
      const step = waiter.calls++;
      assert.ok(step <= steps.length);
      const results = input.messages.filter((item) => item.role === "tool");
      assert.equal(results.length, step + (followup ? firstSteps.length : 0),
        "Unexpected context: " + input.messages.map((item) => item.role).join(",") + " step " + step);
      const prompts = input.messages.filter((item) => item.role === "user").map((item) => textFrom(item.content));
      assert.deepEqual(prompts, followup ? [firstPrompt, followupPrompt] : [firstPrompt]);
      if (followup) {
        assert.ok(input.messages.some((item) => item.role === "assistant" && textFrom(item.content).includes(firstAnswer)));
      }
      const previous = step > 0 && steps[step - 1][0];
      if (previous === "bash") {
        const text = textFrom(results.at(-1).content);
        const index = steps.slice(0, step).filter(([name]) => name === "bash").length - 1;
        assert.equal(observeTests(text), expectedTests[index]);
      }
      if (previous === "read") {
        const contents = textFrom(results.at(-1).content);
        assert.match(contents, /def agent_name/);
        if (followup) assert.ok(contents.includes(edits[0].newText) && contents.includes(edits[1].newText));
      }
      const final = step === steps.length;
      const entry = (delta, finish_reason = null) => ({
        id: "chatcmpl-vault-" + step,
        object: "chat.completion.chunk",
        created: Math.floor(Date.now() / 1000),
        model,
        choices: [{ index: 0, delta, finish_reason }],
      });
      const delta = final
        ? { role: "assistant", content: followup ? "Classified list_files and verified its behavior and four passing tests." : firstAnswer }
        : { role: "assistant", tool_calls: [{
          index: 0, id: (followup ? "call_vault_followup_" : "call_vault_") + step, type: "function",
          function: { name: steps[step][0], arguments: JSON.stringify(steps[step][1]) },
        }] };
      response.writeHead(200, { "Content-Type": "text/event-stream", "Cache-Control": "no-store" });
      for (const chunk of [entry(delta), entry({}, final ? "stop" : "tool_calls")]) {
        response.write("data: " + JSON.stringify(chunk) + "\n\n");
      }
      response.end("data: [DONE]\n\n");
    } catch (error) {
      waiter.error = error;
      if (!response.headersSent) response.writeHead(400);
      response.end("Vault fixture rejected this request");
    }
  });
  try {
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    const { port } = server.address();
    await mkdir(join(config, "cache"), { mode: 0o700 });
    await writeFile(join(config, "models.json"), JSON.stringify({
      providers: {
        "vault-offline": {
          baseUrl: "http://127.0.0.1:" + port + "/v1",
          apiKey: "$VAULT_FIXTURE_TOKEN", api: "openai-completions",
          models: [{ id: model, name: "Scripted offline Vault provider", input: ["text"], reasoning: false }],
        },
      },
    }), { mode: 0o600, flag: "wx" });
    await writeFile(join(config, "settings.json"), JSON.stringify({
      analyticsEnabled: false, checkForUpdates: false, enableSkillCommands: false, retry: { enabled: false },
    }), { mode: 0o600, flag: "wx" });
    const session = await agentSession(process.env.ROAM_PI_SESSION_DIR, workspace, config, [token]);
    assert.equal(session.continued, followup);
    const args = [command, "--mode", "json", ...session.args, "--agent-dir", config,
      "--provider", "vault-offline", "--model", model, "--thinking", "off",
      "--no-approve", "--no-extensions", "--no-mcp", "--no-skills",
      "--no-prompt-templates", "--no-themes", "--no-context-files",
      "--tools", "read,edit,bash",
      followup ? followupPrompt : firstPrompt];
    const child = spawn(process.execPath, args, {
      cwd: workspace, stdio: ["ignore", "pipe", "pipe"],
      env: {
        HOME: config, TMPDIR: config, PATH: process.platform === "linux" ? "/usr/bin:/bin" : "/usr/local/bin:/usr/bin:/bin",
        LANG: "C.UTF-8", NO_COLOR: "1", CI: "1", VAULT_FIXTURE_TOKEN: token,
        PI_CODING_AGENT_DIR: config, XDG_CONFIG_HOME: config, XDG_CACHE_HOME: join(config, "cache"),
        PI_OFFLINE: "1", DO_NOT_TRACK: "1",
      },
      signal: AbortSignal.timeout(60_000),
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (data) => {
      stdout += data;
      if (stdout.length > 1024 * 1024) child.kill("SIGKILL");
    });
    child.stderr.on("data", (data) => {
      stderr += data;
      if (stderr.length > 32 * 1024) child.kill("SIGKILL");
    });
    const [code] = await once(child, "close");
    if (debugOutput) await writeFile(debugOutput, (stdout + "\n" + stderr).replaceAll(token, "[filtered]"), { mode: 0o600, flag: "wx" });
    if (waiter.error) {
      if (debugOutput) throw new Error("Offline fixture rejected a provider request: " + waiter.error.message);
      throw new Error("Offline fixture rejected a provider request");
    }
    assert.equal(code, 0, "Pi failed to complete the coding session");
    assert.equal(waiter.calls, steps.length + 1, "Pi did not run the whole agent loop");
    const events = stdout.trimEnd().split("\n").map((line) => JSON.parse(line));
    const result = verifyEvents(events, steps, expectedTests, followup);
    const current = await readFile(join(workspace, target));
    assert.equal(current.toString(), expected, "The parser did not match the reviewed fixture edits");
    assert.deepEqual(await Promise.all(checks.map((path) => readFile(join(workspace, path)))), originals);
    return { engine: "Pi coding agent", version: pkg.version, model: "offline scripted provider",
      platform: process.platform, architecture: process.arch, pid: child.pid, ...result, ...await session.commit(), edited: target,
      sha256: createHash("sha256").update(current).digest("hex"), originalsPreserved: true };
  } finally {
    server.closeAllConnections();
    await new Promise((done) => server.close(done));
    await rm(config, { recursive: true, force: true });
  }
}

const [packagePath, workdir, debug] = process.argv.slice(2);
try {
  assert.ok(packagePath && workdir && process.argv.length <= 5);
  if (debug) assert.equal(process.platform, "darwin");
  console.log(JSON.stringify(await run(resolve(packagePath), resolve(workdir), debug && resolve(debug))));
} catch (error) {
  console.error(debug ? error : "Pi offline trial failed");
  process.exitCode = 1;
}
