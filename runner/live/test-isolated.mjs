/** Fake Codex app-server protocol for the dynamic-only relay. No real login or model. */
import assert from "node:assert/strict";
import { mkdtemp, readFile, realpath, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { isolatedDecision, nativeTurn } from "./isolated.mjs";

const model = "gpt-6-luna";
const prompt = "Inspect the public example project.";
const fixtureRequest = {
  input: [{ role: "user", content: [{ type: "input_text", text: prompt }] }],
  tools: [{ name: "read", parameters: {
    type: "object", properties: { path: { type: "string" } },
    required: ["path"], additionalProperties: false,
  } }],
};

async function fixture(scenario, verify) {
  const dir = await mkdtemp(join(await realpath(tmpdir()), "roam-isolated-app-test-"));
  const codex = join(dir, "fake-codex.mjs");
  const trace = join(dir, "local-trace.jsonl");
  try {
    assert.ok(/^[^\s\n]+$/.test(process.execPath));
    await writeFile(codex, `#!${process.execPath}
import { appendFileSync } from "node:fs";
import { createInterface } from "node:readline";

const expectedModel = ${JSON.stringify(model)};
const scenario = ${JSON.stringify(scenario)};
const trace = ${JSON.stringify(trace)};
let initialized = false;
const write = (value) => process.stdout.write(JSON.stringify(value) + "\\n");
const result = (id, value) => write({ id, result: value });
const notice = (method, params) => write({ method, params });
for await (const line of createInterface({ input: process.stdin })) {
  const incoming = JSON.parse(line);
  appendFileSync(trace, JSON.stringify({ ...incoming, argv: process.argv.slice(2) }) + "\\n");
  const { id, method, params } = incoming;
  if (id === 1 && method === "initialize") {
    result(1, { codexHome: process.cwd(), platformFamily: "unix", platformOs: "macos", userAgent: "test-fixture" });
  } else if (id === undefined && method === "initialized") {
    initialized = true;
  } else if (id === 2 && method === "thread/start" && initialized) {
    const value = { thread: { id: "thread" }, model: expectedModel, sandbox: { type: "readOnly", networkAccess: false },
      approvalPolicy: "never", instructionSources: [], isolatedDynamicTools: true };
    if (scenario === "dynamic-unconfirmed") value.isolatedDynamicTools = false;
    if (scenario === "dynamic-omitted") delete value.isolatedDynamicTools;
    if (scenario === "model-mismatch") value.model = "different-model";
    if (scenario === "sandbox-unsafe") value.sandbox = { type: "workspaceWrite", networkAccess: false };
    if (scenario === "network-unsafe") value.sandbox.networkAccess = true;
    if (scenario === "approval-mismatch") value.approvalPolicy = "on-request";
    if (scenario === "inherited-instructions") value.instructionSources = ["/fixture/AGENTS.md"];
    if (scenario === "instructions-malformed") value.instructionSources = "";
    result(2, value);
  } else if (id === 3 && method === "turn/start") {
    result(3, { turn: { id: "turn" } });
    if (scenario === "answer" || scenario === "wrong-answer-thread" || scenario === "wrong-answer-turn") {
      const threadId = scenario === "wrong-answer-thread" ? "other-thread" : "thread";
      const turnId = scenario === "wrong-answer-turn" ? "other-turn" : "turn";
      notice("item/completed", { threadId, turnId, completedAtMs: 100,
        item: { id: "message", type: "agentMessage", phase: "final_answer", text: "Finished." } });
      notice("turn/completed", { threadId, turn: { id: turnId, status: "completed" } });
    } else {
      const tool = {
        threadId: "thread", turnId: "turn", tool: "read", callId: "fixture-call", arguments: { path: "fixture.txt" },
      };
      if (scenario === "unknown-tool") tool.tool = "host_shell";
      if (scenario === "wrong-tool-thread") tool.threadId = "other-thread";
      if (scenario === "wrong-tool-turn") tool.turnId = "other-turn";
      if (scenario === "namespaced-tool") tool.namespace = "other";
      if (scenario === "bad-tool-arguments") tool.arguments.path = 7;
      write({ id: 52, method: "item/tool/call", params: tool });
    }
  } else if (id === 52 && scenario === "duplicate-call") {
    write({id:53,method:"item/tool/call",params:{threadId:"thread",turnId:"turn",tool:"read",callId:"fixture-call",arguments:{path:"fixture.txt"}}});
  } else if (id === 52 && scenario === "resume" && incoming.result?.contentItems[0].text === "from-guest") {
    notice("item/completed",{threadId:"thread",turnId:"turn",item:{type:"agentMessage",phase:"final_answer",text:"Confirmed."}});
    notice("turn/completed",{threadId:"thread",turn:{id:"turn",status:"completed"}});
  } else if (id === 4 && method === "turn/interrupt") {
    result(4, {});
  }
}
`, { mode: 0o700, flag: "wx" });
    const decide = () => isolatedDecision({ codex, model, dir, request: fixtureRequest,
      signal: AbortSignal.timeout(4000) });
    const requests = async () => {
      const data = await readFile(trace, "utf8");
      return data.trimEnd().split("\n").map((entry) => JSON.parse(entry));
    };
    await verify({ decide, requests, codex, dir });
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

for (const scenario of [
  "dynamic-unconfirmed", "dynamic-omitted", "model-mismatch", "sandbox-unsafe",
  "network-unsafe", "approval-mismatch", "inherited-instructions", "instructions-malformed",
]) {
  test(`isolated mode denies ${scenario} before the model turn`, async () => {
    await fixture(scenario, async ({ decide, requests }) => {
      await assert.rejects(decide());
      assert.deepEqual((await requests()).map(({ method }) => method), ["initialize", "initialized", "thread/start"]);
    });
  });
}

test("a native dynamic function call becomes one validated guest operation and interrupts the host turn", async () => {
  await fixture("tool", async ({ decide, requests }) => {
    assert.deepEqual(await decide(), { kind: "tool", text: "", tool: "read", argumentsJson: '{"path":"fixture.txt"}' });
    const frames = await requests();
    assert.deepEqual(frames.map(({ method }) => method),
      ["initialize", "initialized", "thread/start", "turn/start", "turn/interrupt"]);
    const start = frames.find(({ method }) => method === "thread/start");
    assert.ok(start.argv.includes("app-server"));
    assert.ok(start.argv.includes("--stdio"));
    assert.equal(start.params.isolatedDynamicTools, true);
    assert.equal(start.params.ephemeral, true);
    assert.deepEqual(start.params.environments, []);
    assert.equal(start.params.approvalPolicy, "never");
    assert.equal(start.params.sandbox, "read-only");
    assert.deepEqual(start.params.dynamicTools.map(({ name }) => name), ["read"]);
    assert.deepEqual(start.params.dynamicTools[0].inputSchema.properties, { path: { type: "string" } });
    const turn = frames.find(({ method }) => method === "turn/start");
    assert.match(JSON.stringify(turn.params.input), new RegExp(prompt.replace(".", "\\.")));
    assert.equal(turn.params.threadId, "thread");
    assert.equal(frames.at(-1).params.threadId, "thread");
    assert.equal(frames.at(-1).params.turnId, "turn");
  });
});

test("only the bound thread and turn can produce a completed final answer", async () => {
  await fixture("answer", async ({ decide, requests }) => {
    assert.deepEqual(await decide(), { kind: "answer", text: "Finished.", tool: "", argumentsJson: "" });
    const frames = await requests();
    assert.ok(frames.some((request) => request.method === "turn/start"));
    assert.ok(frames.every((request) => request.id !== 52));
  });
  for (const scenario of ["wrong-answer-thread", "wrong-answer-turn"]) {
    await fixture(scenario, async ({ decide }) => {
      await assert.rejects(decide());
    });
  }
});

for (const scenario of ["unknown-tool", "wrong-tool-thread", "wrong-tool-turn", "namespaced-tool", "bad-tool-arguments"]) {
  test(`a dynamic call rejects ${scenario} without an execution or tool result`, async () => {
    await fixture(scenario, async ({ decide, requests }) => {
      await assert.rejects(decide());
      const frames = await requests();
      assert.ok(frames.some((request) => request.method === "turn/start"));
      assert.ok(frames.every((request) => request.id !== 52));
    });
  });
}

test("bind the outstanding native operation to one matching Pi tool response",async()=>{
 await fixture("resume",async ({codex,dir,requests})=>{
  const session=nativeTurn({codex,dir,model});
  try{
    const next=q=>session.decide(q,AbortSignal.timeout(4000),"abc");
    const first=await next(fixtureRequest);
    assert.equal(first.tool,"read");
    const q={...fixtureRequest,input:[...fixtureRequest.input,
      {type:"function_call",call_id:"call_abc",name:first.tool,arguments:first.argumentsJson},
      {type:"function_call_output",call_id:"call_abc",output:"from-guest"}]};
    for(const change of [v=>v.input[2].call_id="other",v=>v.input[1].arguments='{}',v=>v.input[0].content[0].text='different',v=>v.tools=[]]){
      const bad=structuredClone(q);change(bad);await assert.rejects(next(bad));
    }
    assert.equal((await next(q)).text,"Confirmed.");
    await assert.rejects(next(q));
    const log=await requests();
    assert.equal(log.filter(o=>o.id===52).length,1);
    assert.equal(log.filter(o=>o.method==="turn/start").length,1);
  }finally{await session.close()}
 });
});

test("reject reuse of a native operation id in a single turn",async()=>{
 await fixture("duplicate-call",async({codex,dir})=>{
  const session=nativeTurn({codex,dir,model});
  try{
    const next=q=>session.decide(q,AbortSignal.timeout(4000),"abc");
    const first=await next(fixtureRequest);
    await assert.rejects(next({...fixtureRequest,input:[...fixtureRequest.input,
      {type:"function_call",call_id:"call_abc",name:first.tool,arguments:first.argumentsJson},
      {type:"function_call_output",call_id:"call_abc",output:"from-guest"}]}));
  }finally{await session.close()}
 });
});
