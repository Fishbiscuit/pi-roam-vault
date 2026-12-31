/** Verify the stateless Responses wire profile with OpenCode-style tool declarations. */
import assert from "node:assert/strict";
import { lstat, mkdtemp, readFile, realpath, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { startRelay } from "./codex-relay.mjs";
import { decodeChoice, decisionSchema } from "./protocol.mjs";

const root = await mkdtemp(join(await realpath(tmpdir()), "roam-opencode-relay-test-"));
const registry = join(root, "relay.json");
const model = "gpt-6-luna";
const tools = [
  { type: "function", name: "read", parameters: {
    type: "object", properties: { filePath: { type: "string" }, limit: { type: "integer" } },
    required: ["filePath"], additionalProperties: false,
  } },
  { type: "function", name: "shell", parameters: {type:"object", properties:{command:{type:"string"},workdir:{type:"string"},timeout:{type:"integer"},background:{type:"boolean"},persistent:{type:"boolean"}},required:["command"]} },
  { type: "function", name: "patch", parameters: {
    oneOf: [{ $ref: "#/$defs/textPatch" }, { $ref: "#/$defs/fileEdit" }],
    $defs: {
      textPatch: { type: "object", properties: { mode: { const: "patch" }, patch: { type: "string" } },
        required: ["mode", "patch"] },
      fileEdit: { type: "object", properties: { mode: { const: "edit" }, path: { type: "string" },
        line: { type: ["integer", "null"] } }, required: ["mode", "path", "line"] },
    },
  } },
  { type: "function", name: "glob", parameters: { type: "object", properties: { pattern: { type: "string" } },
    required: ["pattern"] } },
  { type: "function", name: "grep", parameters: { type: "object", properties: { pattern: { type: "string" } },
    required: ["pattern"] } },
  { type: "function", name: "question", parameters: { type: "object", properties: { question: { type: "string" } },
    required: ["question"] } },
  { type: "function", name: "execute", parameters: { type: "object", properties: { code: { type: "string" } } } },
  { type: "function", name: "multiedit", parameters: { $ref: "https://example.invalid/schema.json" } },
  { type: "function", name: "apply_patch", parameters: { $ref: "#/$defs/self", $defs: { self: { $ref: "#/$defs/self" } } } },
  { type: "function", name: "webfetch", parameters: { type: "object", properties: { url: { type: "string" } } } },
  { type: "function", name: "task", parameters: {} },
];
const history = [{ role: "user", content: [{ type: "input_text", text: "Review the public BSD example project." }] }];
let relay;
let decisions = 0;
try {
  relay = await startRelay({ registry, client: "opencode", model, limit: 2, decide: async (request) => {
    assert.deepEqual(request.tools.map(({ name }) => name), ["read", "shell", "patch", "glob", "grep", "question"]);
    const schema = JSON.parse(JSON.stringify(decisionSchema(request)));
    const choices = schema.properties.choice.anyOf;
    assert.equal(choices.length, 7);
    const shell=decodeChoice({choice:{kind:"tool",tool:"shell",arguments:{command:"echo test",workdir:null,timeout:null,background:null,persistent:null}}},request);
    assert.equal(shell.tool, "shell");
    const textPatch = decodeChoice({ choice: { kind: "tool", tool: "patch",
      arguments: { mode: "patch", patch: "sample line replacement" } } }, request);
    assert.equal(textPatch.argumentsJson, '{"mode":"patch","patch":"sample line replacement"}');
    const fileEdit = decodeChoice({ choice: { kind: "tool", tool: "patch",
      arguments: { mode: "edit", path: "example.txt", line: null } } }, request);
    assert.equal(fileEdit.argumentsJson, '{"mode":"edit","path":"example.txt","line":null}');
    assert.throws(() => decodeChoice({ choice: { kind: "tool", tool: "patch",
      arguments: { mode: "edit", patch: "wrong branch" } } }, request));
    assert.throws(() => decodeChoice({ choice: { kind: "tool", tool: "execute", arguments: {} } }, request));
    assert.throws(() => decodeChoice({ choice: { kind: "tool", tool: "patch",
      arguments: { mode: "edit", path: "example.txt" } } }, request));
    const read = choices[1].properties.arguments;
    assert.deepEqual(read.required, ["filePath", "limit"]);
    assert.deepEqual(read.properties.limit, { anyOf: [{ type: "integer" }, { type: "null" }] });
    assert.throws(() => decodeChoice({ choice: { kind: "tool", tool: "webfetch", arguments: {} } }, request));
    assert.throws(() => decodeChoice({ choice: { kind: "tool", tool: "read", arguments: { filePath: 55 } } }, request));
    assert.throws(() => decodeChoice({ choice: { kind: "tool", tool: "read", arguments: { limit: 3 } } }, request));
    const choice = decisions++ === 0
      ? { kind: "tool", tool: "read", arguments: { filePath: "LICENSE", limit: null } }
      : { kind: "answer", text: "The supplied fixture has a BSD license." };
    return decodeChoice({ choice }, request);
  } });
  const { token } = JSON.parse(await readFile(registry, "utf8"));
  const request = (patch) => fetch("http://127.0.0.1:" + relay.port + "/v1/responses", {
    method: "POST", headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" },
    body: JSON.stringify({ model, stream: true, store: false, input: history, tools, ...patch }),
    signal: AbortSignal.timeout(3000),
  });
  for (const invalid of [
    { previous_response_id: "resp_other" },
    { input: [{ type: "item_reference", id: "item_other" }] },
    { input: [{ type: "input_file", file_id: "file_other" }] },
    { tools: [], instructions: "Answer this unrelated request." },
    { tools: [], input: [{ role: "user", content: "You are a title generator." }] },
  ]) {
    const rejected = await request(invalid);
    assert.equal(rejected.status, 400);
    await rejected.arrayBuffer();
  }
  assert.equal(decisions, 0);
  const events = async (res) => {
    assert.equal(res.status, 200);
    const frames = (await res.text()).trim().split("\n\n")
      .map((record) => JSON.parse(record.split("\n")[1].slice(6)));
    assert.deepEqual(frames.map((frame) => frame.sequence_number), frames.map((_, index) => index));
    return frames;
  };
  const title = { tools: [], instructions: "You are a title generator. Return a title only." };
  const localTitle = await events(await request(title));
  assert.equal(localTitle.find((frame) => frame.type === "response.output_text.delta").delta, "Coding session");
  assert.equal(decisions, 0);
  const read = await events(await request({}));
  const call = read.find((frame) => frame.type === "response.output_item.done").item;
  assert.equal(read.find((frame) => frame.type === "response.function_call_arguments.delta").delta, '{"filePath":"LICENSE"}');
  assert.equal(call.name, "read");
  const continued = [...history, call,
    { type: "function_call_output", call_id: call.call_id, output: "Fixture BSD License" }];
  const answer = await events(await request({ input: continued }));
  assert.equal(answer.find((frame) => frame.type === "response.output_text.delta").delta,
    "The supplied fixture has a BSD license.");
  assert.equal(answer.at(-1).type, "response.completed");
  const exhausted = await request({});
  assert.equal(exhausted.status, 429);
  await exhausted.arrayBuffer();
  assert.equal(decisions, 2);
  for (let index = 0; index < 11; index++) await events(await request(title));
  const cappedTitle = await request(title);
  assert.equal(cappedTitle.status, 429);
  await cappedTitle.arrayBuffer();
  assert.equal(decisions, 2);
  const port = relay.port;
  await relay.close();
  await assert.rejects(lstat(registry), { code: "ENOENT" });
  console.log(JSON.stringify({ port, typedDecisions: decisions, statelessHistory: true,
    nonCodingToolsHidden: true, responsesStreaming: true, titleRequestsWithoutModel: 12, registryRemoved: true }));
} finally {
  await relay?.close();
  await rm(root, { recursive: true, force: true });
}
