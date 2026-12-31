import assert from "node:assert/strict";
import test from "node:test";
import { normalizeContext, type Message, type Model } from "@earendil-works/pi-roam/v1/worker";
import { nativeModel, nativeModelApi, nativeModelId, vaultProjectTool } from "../native-chat.contract.ts";
import { nativeChatProvider, routeNativeChat } from "../native-chat.worker.ts";

const text = (value: string) => ({ type: "text" as const, text: value });
const sender = text('<sender kind="person" person="opaque-id" name="A &amp; B"/>');
const nativeTool = {
  name: vaultProjectTool, description: "Run an approved task in the guest.",
  parameters: { type: "object", properties: { message: { type: "string" } }, required: ["message"] },
};
const available: Message = { role: "system", content: "", toolsAdded: [nativeTool], timestamp: 1 };
const said = (value: string): Message => ({ role: "user", content: [sender, text(value)], timestamp: 2 });
const local = nativeChatProvider();
const model = nativeModel as Model<string>;

test("the native model dispatches only vault_project and only sends the person's plain text", () => {
  const action = routeNativeChat([available, said("Improve the public project tests.")]);
  assert.deepEqual(action, { kind: "tool", message: "Improve the public project tests." });
  assert.doesNotMatch(JSON.stringify(action), /opaque-id|A &amp; B/);
  const other: Message = { ...available, toolsAdded: [{ ...nativeTool, name: "bash" }] };
  assert.deepEqual(routeNativeChat([other, said("Improve the project tests.")]),
    { kind: "answer", text: "Select the AI Vault machine and /workspace, then try again." });
  const removed: Message = { role: "system", content: "", toolsRemoved: [{ name: vaultProjectTool }], timestamp: 3 };
  assert.deepEqual(routeNativeChat([available, said("Improve the project tests."), removed]),
    { kind: "answer", text: "AI Vault" });
});

test("the native model refuses attachments, hidden extra context, agent senders and invalid text", () => {
  const personText = text("Update tests");
  const image = { type: "image" as const, data: "fixture", mimeType: "image/png" };
  const agent = text('<sender kind="agent" session="agent-id" name="Agent"/>');
  for (const content of ["No sender block", [personText], [sender, personText, text("digest")], [sender, image],
    [agent, personText], [sender, text("x\u0000b")], [sender, text("x".repeat(4001))], [sender, text("   ")]]) {
    assert.equal(routeNativeChat([available, { role: "user", content, timestamp: 2 }]).kind, "answer");
  }
});

test("interleaved native streams stay independent and produce native tool events", async () => {
  const request = (message: string) => local.streamSimple(model, normalizeContext({
    messages: [available, said(message)],
  }));
  const one = request("Inspect dependencies.");
  const two = request("Update the fixtures.");
  const [first, second] = await Promise.all([one.result(), two.result()]);
  assert.equal(first.stopReason, "toolUse");
  assert.equal(second.stopReason, "toolUse");
  const a = first.content[0];
  const b = second.content[0];
  assert.ok(a?.type === "toolCall" && b?.type === "toolCall");
  assert.equal(a.name, vaultProjectTool);
  assert.equal(b.name, vaultProjectTool);
  assert.notEqual(a.id, b.id);
  assert.deepEqual(a.arguments, { message: "Inspect dependencies." });
  assert.deepEqual(b.arguments, { message: "Update the fixtures." });
  assert.equal(first.model, nativeModelId);
  assert.equal(first.api, nativeModelApi);
  const events: string[] = [];
  for await (const event of one) events.push(event.type);
  assert.deepEqual(events, ["start", "toolcall_start", "toolcall_delta", "toolcall_end", "done"]);
});

test("the native model exposes only a matching immediately preceding native tool result", async () => {
  const user = said("Inspect the code.");
  const context = normalizeContext({ messages: [available, user] });
  const previous = await local.streamSimple(model, context).result();
  const call = previous.content[0];
  assert.ok(call?.type === "toolCall");
  const result = { role: "toolResult" as const, toolCallId: call.id, toolName: vaultProjectTool,
    content: [text("Guest test passed.")], isError: false, timestamp: 3 };
  assert.deepEqual(routeNativeChat([available, user, previous, result]), { kind: "answer", text: "Guest test passed." });
  assert.match((await local.streamSimple(model, normalizeContext({
    messages: [available, user, previous, { ...result, isError: true }],
  })).result()).content.map((content) => content.type === "text" ? content.text : "").join(),
  /Guest operation failed/);
  const wrong: Message[][] = [
    [available, user, previous, { ...result, toolCallId: "another-tool-call" }],
    [available, user, previous, { ...result, toolName: "bash" }],
    [available, user, previous, result, result],
    [available, user, { ...previous, api: "openai-responses" }, result],
    [available, user, { ...previous, model: "other" }, result],
  ];
  for (const conversation of wrong) {
    assert.deepEqual(routeNativeChat(conversation), { kind: "answer", text: "No matching AI Vault tool result." });
  }
});

test("model mismatch and pre-aborted calls produce no native tool operation", async () => {
  const request = normalizeContext({ messages: [available, said("Run tests.")] });
  const bad = await local.streamSimple({ ...model, id: "different" }, request).result();
  const cancelled = await local.streamSimple(model, request, { signal: AbortSignal.abort() }).result();
  assert.equal(bad.stopReason, "error");
  assert.equal(cancelled.stopReason, "aborted");
  assert.deepEqual(cancelled.content, []);
});
