/**
 * Run one Pi coding turn against a provider on the AI Vault SSH loopback proxy.
 * The broker prepares the working copy and owns review and adoption.
 */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { lstat, mkdir, mkdtemp, open, readFile, realpath, readdir, rename, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { constants } from "node:fs";
import { isAbsolute, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const profiles = {
  openai: ["OPENAI_BASE_URL", "OPENAI_API_KEY", "/openai/v1", "openai-responses"],
  anthropic: ["ANTHROPIC_BASE_URL", "ANTHROPIC_API_KEY", "/anthropic", "anthropic-messages"],
  openrouter: ["OPENROUTER_BASE_URL", "OPENROUTER_API_KEY", "/openrouter/v1", "openai-completions"],
  gemini: ["GOOGLE_GENERATIVE_AI_BASE_URL", "GEMINI_API_KEY", "/gemini/v1beta", "google-generative-ai"],
  ollama: ["OLLAMA_BASE_URL", "OLLAMA_API_KEY", "/ollama/v1", "openai-completions"],
};

function settingsFor(provider, model, env) {
  const profile = Object.hasOwn(profiles, provider) && profiles[provider];
  assert.ok(profile);
  assert.ok(model.length <= 128);
  const pattern = provider === "ollama" ? /^[A-Za-z0-9][A-Za-z0-9._/-]*(?::[A-Za-z0-9][A-Za-z0-9._-]*)?$/
    : /^[A-Za-z0-9][A-Za-z0-9._/-]*$/;
  assert.match(model, pattern);
  const [urlName, keyName, expectedPath, api] = profile;
  const url = new URL(env[urlName]);
  assert.equal(url.protocol, "http:");
  assert.equal(url.hostname, "127.0.0.1");
  assert.ok(url.port && !url.username && !url.password && !url.hash && !url.search);
  assert.ok(url.pathname === expectedPath || url.pathname === expectedPath + "/");
  const key = env[keyName] ?? "";
  assert.match(key, /^ai_cap_[a-f0-9]{48}$/);
  const baseUrl = url.origin + expectedPath;
  return { baseUrl, api, key, model };
}

async function readPrompt(stream) {
  const chunks = [];
  let size = 0;
  for await (const bytes of stream) {
    size += bytes.length;
    assert.ok(size <= 16 * 1024);
    chunks.push(bytes);
  }
  const prompt = new TextDecoder("utf8", { fatal: true }).decode(Buffer.concat(chunks));
  assert.ok(prompt.trim() && !prompt.includes("\0"));
  return prompt;
}

const sessionLimit = 1024 * 1024;

async function readTranscript(path) {
  const fd = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = await fd.stat();
    assert.ok(stat.isFile() && stat.nlink === 1 && stat.uid === process.getuid() &&
      !(stat.mode & 0o077) && stat.size > 0 && stat.size <= sessionLimit);
    const data = await fd.readFile({ encoding: "utf8" });
    assert.ok(Buffer.byteLength(data) === stat.size);
    const entries = data.trimEnd().split("\n").map((line) => JSON.parse(line));
    assert.ok(entries.length <= 4096);
    const [header, ...messages] = entries;
    assert.ok(header.type === "session" && header.version === 3 &&
      typeof header.id === "string" && isAbsolute(header.cwd));
    const turns = messages.filter((entry) => entry.type === "message" && entry.message?.role === "user").length;
    return { entries, turns };
  } finally {
    await fd.close();
  }
}

export async function agentSession(directory, workspace, config, secrets = []) {
  if (!directory) return { args: ["--no-session"], continued: false,
    async commit() { return { turnCount: 1, continued: false }; } };
  assert.ok(isAbsolute(directory));
  const sessionDirectory = await realpath(directory);
  assert.equal(directory, sessionDirectory);
  const fromWorkspace = relative(workspace, sessionDirectory);
  assert.ok(fromWorkspace === ".." || fromWorkspace.startsWith("../"), "Session directory must be outside the workspace");
  const stat = await lstat(sessionDirectory);
  assert.ok(stat.isDirectory() && stat.uid === process.getuid() && !(stat.mode & 0o077));
  const names = await readdir(sessionDirectory);
  assert.ok(names.length === 0 || names.length === 1 && names[0] === "session.jsonl");
  const stored = join(sessionDirectory, "session.jsonl");
  // Pi migrates JSONL files found at the agent-config root. Keep this journal in a subdirectory.
  const journal = join(config, "run-transcript");
  await mkdir(journal, { mode: 0o700 });
  const temporary = join(journal, "conversation.jsonl");
  const rewrite = (transcript) => transcript.map((entry) => JSON.stringify(entry)).join("\n") + "\n";
  const previous = names.length ? await readTranscript(stored) : null;
  if (previous) {
    assert.ok(previous.turns > 0);
    previous.entries[0].cwd = workspace;
  }
  await writeFile(temporary, previous ? rewrite(previous.entries) : "", { mode: 0o600, flag: "wx" });
  return {
    args: ["--session", temporary],
    continued: Boolean(previous),
    async commit() {
      const next = await readTranscript(temporary);
      assert.equal(next.turns, (previous?.turns ?? 0) + 1);
      assert.equal(next.entries[0].cwd, workspace);
      if (previous) assert.equal(next.entries[0].id, previous.entries[0].id);
      // Persist context only after successful completion. Never persist configured
      // authentication values, including temporary AI Vault capabilities.
      function filter(value) {
        if (typeof value === "string") {
          for (const secret of secrets) if (secret) value = value.replaceAll(secret, "[filtered]");
          return value.replace(/ai_cap_[a-f0-9]{48}/gi, "[filtered]");
        }
        if (Array.isArray(value)) return value.map(filter);
        if (value && typeof value === "object") {
          return Object.fromEntries(Object.entries(value).map(([key, child]) => [filter(key), filter(child)]));
        }
        return value;
      }
      const payload = rewrite(next.entries.map(filter));
      assert.ok(Buffer.byteLength(payload) <= sessionLimit);
      const swap = await mkdtemp(join(sessionDirectory, ".publish-"));
      try {
        const staged = join(swap, "session.jsonl");
        await writeFile(staged, payload, { mode: 0o600, flag: "wx" });
        await rename(staged, stored);
      } finally {
        await rm(swap, { recursive: true, force: true });
      }
      return { turnCount: next.turns, continued: Boolean(previous) };
    },
  };
}

async function runAgent(packageRoot, workspace, proxy, prompt, config, session) {
  const command = join(packageRoot, "dist", "bundle", "cli.js");
  const args = [command, "--mode", "rpc", ...session.args, "--agent-dir", config,
    "--provider", "vault-proxy", "--model", proxy.model, "--thinking", "off", "--no-approve",
    "--no-extensions", "--no-mcp", "--no-skills", "--no-prompt-templates", "--no-themes",
    "--no-context-files", "--tools", "read,write,edit,bash,grep,find,ls"];
  const child = spawn(process.execPath, args, {
    cwd: workspace, stdio: ["pipe", "pipe", "ignore"], detached: true,
    env: {
      HOME: config, TMPDIR: config, PATH: "/opt/roam-pi:/usr/local/bin:/usr/bin:/bin",
      LANG: "C.UTF-8", CI: "1", NO_COLOR: "1", DO_NOT_TRACK: "1",
      PI_OFFLINE: "1", PI_CODING_AGENT_DIR: config, XDG_CONFIG_HOME: config,
      XDG_CACHE_HOME: join(config, "cache"), VAULT_PROXY_CAPABILITY: proxy.key,
    },
  });
  let terminated = false;
  const stop = () => {
    if (terminated || !child.pid) return;
    try { process.kill(-child.pid, "SIGKILL"); }
    catch (error) { if (error.code !== "ESRCH") throw error; }
  };
  const setDeadline = setTimeout(stop, 170_000);
  const signalHandler = () => stop();
  process.once("SIGTERM", signalHandler);
  process.once("SIGHUP", signalHandler);
  process.once("SIGINT", signalHandler);
  const tools = [];
  let buffered = "";
  let bytes = 0;
  let accepted = false;
  let settled = false;
  let last = null;
  let fault;
  child.stdout.setEncoding("utf8");
  child.stdout.on("data", (chunk) => {
    try {
      bytes += Buffer.byteLength(chunk);
      assert.ok(bytes <= 4 * 1024 * 1024);
      buffered += chunk;
      const records = buffered.split("\n");
      buffered = records.pop();
      for (const record of records) {
        if (!record) continue;
        const event = JSON.parse(record);
        if (event.type === "response" && event.id === "vault-task") {
          assert.ok(event.success && event.data?.disposition === "started");
          accepted = true;
        } else if (event.type === "message_end" && event.message?.role === "assistant") {
          last = event.message;
        } else if (event.type === "tool_execution_end") {
          assert.ok(tools.length < 100);
          assert.ok(["read", "write", "edit", "bash", "grep", "find", "ls"].includes(event.toolName));
          tools.push({ name: event.toolName, error: Boolean(event.isError) });
        } else if (event.type === "agent_settled") {
          assert.equal(event.aborted, false);
          settled = true;
          child.stdin.end();
        }
      }
    } catch (error) {
      fault = error;
      stop();
    }
  });
  child.stdin.on("error", () => stop());
  const closed = once(child, "close");
  child.stdin.write(JSON.stringify({ id: "vault-task", type: "prompt", message: prompt }) + "\n");
  try {
    const [exit] = await closed;
    terminated = true;
    if (fault) throw fault;
    assert.ok(exit === 0 && accepted && settled && last && ["stop", "length"].includes(last.stopReason));
    const text = (last.content ?? []).filter((part) => part.type === "text").map((part) => part.text).join("\n");
    // Tool outputs remain in the guest. Limit the transcript exported to Roam.
    const summary = text.replaceAll(proxy.key, "[filtered]")
      .replace(/ai_cap_[a-f0-9]+/gi, "[filtered]").slice(0, 4000);
    return { engine: "Pi coding agent", version: "1.10.0", model: proxy.model, transport: "AI Vault proxy",
      platform: process.platform, architecture: process.arch, tools, summary };
  } finally {
    clearTimeout(setDeadline);
    stop();
    process.off("SIGTERM", signalHandler);
    process.off("SIGHUP", signalHandler);
    process.off("SIGINT", signalHandler);
  }
}

export async function run(packageRoot, workdir, provider, model, input, env = process.env) {
  const workspace = await realpath(workdir);
  if (process.platform === "linux") {
    assert.equal(process.arch, "arm64");
    assert.match(workspace, /^\/(workspace|tmp\/roam-[a-z0-9_]{8}\/src)$/);
  }
  const trustedPackage = await realpath(packageRoot);
  const pkg = JSON.parse(await readFile(join(trustedPackage, "package.json"), "utf8"));
  assert.equal(pkg.name, "@earendil-works/pi-coding-agent");
  assert.equal(pkg.version, "1.10.0");
  const proxy = settingsFor(provider, model, env);
  const prompt = await readPrompt(input);
  const config = await mkdtemp(join(tmpdir(), "roam-vault-provider-"));
  try {
    await mkdir(join(config, "cache"), { mode: 0o700 });
    await writeFile(join(config, "models.json"), JSON.stringify({
      providers: {
        "vault-proxy": {
          baseUrl: proxy.baseUrl, api: proxy.api, apiKey: "$VAULT_PROXY_CAPABILITY",
          models: [{ id: proxy.model, name: proxy.model, input: ["text"], reasoning: false }],
        },
      },
    }), { mode: 0o600, flag: "wx" });
    await writeFile(join(config, "settings.json"), '{"retry":{"enabled":false},"compaction":{"enabled":false}}', {
      mode: 0o600, flag: "wx",
    });
    const session = await agentSession(env.ROAM_PI_SESSION_DIR, workspace, config, [proxy.key]);
    const receipt = await runAgent(trustedPackage, workspace, proxy, prompt, config, session);
    return { ...receipt, ...await session.commit() };
  } finally {
    await rm(config, { recursive: true, force: true });
  }
}

if (process.argv[1] && await realpath(process.argv[1]).catch(() => null) === fileURLToPath(import.meta.url)) {
  try {
    const args = process.argv.slice(2);
    assert.equal(args.length, 4);
    console.log(JSON.stringify(await run(...args, process.stdin)));
  } catch {
    console.error("Pi provider task failed");
    process.exitCode = 1;
  }
}
