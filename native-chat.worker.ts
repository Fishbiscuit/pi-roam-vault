import { type FacetSelf, type Model, type Api } from "@earendil-works/pi-roam/v1";
import {
  createAssistantMessageEventStream, createProvider, getCurrentTools,
  type AssistantMessage, type Message, type ProviderStreams, type TextContent,
} from "@earendil-works/pi-roam/v1/worker";
import { thingHarness } from "@earendil-works/pi-roam/v1/worker/harness";
import { ModelProviderCode } from "@earendil-works/pi-roam/v1/worker/providers";
import {
  VaultLocalModel, nativeModel, nativeModelApi, nativeModelId, nativeProviderName, nativeProviderType, vaultProjectTool,
} from "./native-chat.contract.ts";

const toolId = /^vault-native-[a-f0-9]{32}$/;
const personSender = /^<sender kind="person" person="[A-Za-z0-9_.:-]{1,128}" name="(?:[^"<>&\r\n]|&(?:amp|quot|lt|gt);){0,512}"\/>$/;
const controls = /[\x00-\x08\x0b-\x1f\x7f-\x9f]/g;
const answer = (text: string) => ({ kind: "answer" as const, text });
type Operation = ReturnType<typeof answer> | { kind: "tool"; message: string };

const textBlock = (value: unknown): value is TextContent => value !== null && typeof value === "object" &&
  "type" in value && value.type === "text" && "text" in value && typeof value.text === "string";

/** A fixed route. Never falls back to any other tool or sends anything over the network. */
export function routeNativeChat(messages: readonly Message[]): Operation {
  const latest = messages.findLastIndex((message) => message.role !== "system");
  const last = messages[latest];
  if (last?.role === "toolResult") {
    const previous = messages.slice(0, latest).findLast((message) => message.role !== "system");
    const call = previous?.role === "assistant" && previous.content.length === 1 ? previous.content[0] : undefined;
    if (last.toolName !== vaultProjectTool || !toolId.test(last.toolCallId) ||
        previous?.role !== "assistant" || previous.model !== nativeModelId || previous.api !== nativeModelApi ||
        call?.type !== "toolCall" || call.name !== vaultProjectTool || call.id !== last.toolCallId ||
        !Array.isArray(last.content) || !last.content.every(textBlock)) {
      return answer("No matching AI Vault tool result.");
    }
    const text = last.content.map((part) => part.text).join("\n").replace(controls, "").slice(0, 20_000);
    return answer((last.isError ? "Guest operation failed.\n\n" : "") + (text.trim() ? text : "No guest output."));
  }
  const tools = getCurrentTools(messages);
  if (!tools.length) return answer("AI Vault");
  if (tools.filter((tool) => tool.name === vaultProjectTool).length !== 1) {
    return answer("Select the AI Vault machine and /workspace, then try again.");
  }
  if (last?.role !== "user") return answer("Use the project conversation to message Pi in Vault.");
  const parts = last.content;
  if (!Array.isArray(parts) || parts.length !== 2 || !parts.every(textBlock) || !personSender.test(parts[0]!.text)) {
    return answer("Send one plain text project task as a person.");
  }
  const message = parts[1]!.text;
  if (!message.trim() || message.length > 4000 || /[\x00-\x08\x0b-\x1f\x7f-\x9f]/.test(message)) {
    return answer("Send one plain text project task of up to 4000 characters.");
  }
  return { kind: "tool", message };
}

function usage(): AssistantMessage["usage"] {
  return { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, totalTokens: 0,
    cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 } };
}

const stream: ProviderStreams["streamSimple"] = (model, context, options) => {
  const result = createAssistantMessageEventStream();
  const message: AssistantMessage = {
    role: "assistant", api: model.api, model: model.id, provider: model.provider,
    content: [], usage: usage(), stopReason: "stop", timestamp: Date.now(),
  };
  if (options?.signal?.aborted || model.id !== nativeModelId || model.api !== nativeModelApi) {
    const reason = options?.signal?.aborted ? "aborted" : "error";
    message.stopReason = reason;
    message.errorMessage = reason === "aborted" ? "Request cancelled." : "Vault Local does not offer this model.";
    result.push({ type: "error", reason, error: message });
    return result;
  }

  const decision = routeNativeChat(context.messages);
  result.push({ type: "start", partial: message });
  if (decision.kind === "tool") {
    const toolCall = {
      type: "toolCall" as const,
      id: "vault-native-" + crypto.randomUUID().replaceAll("-", ""),
      name: vaultProjectTool, arguments: { message: decision.message },
    };
    message.content.push({ ...toolCall, arguments: {} });
    result.push({ type: "toolcall_start", contentIndex: 0, partial: message });
    message.content[0] = toolCall;
    result.push({ type: "toolcall_delta", contentIndex: 0, delta: JSON.stringify(toolCall.arguments), partial: message });
    result.push({ type: "toolcall_end", contentIndex: 0, toolCall, partial: message });
    message.stopReason = "toolUse";
  } else {
    const text: TextContent = { type: "text", text: "" };
    message.content.push(text);
    result.push({ type: "text_start", contentIndex: 0, partial: message });
    text.text = decision.text;
    result.push({ type: "text_delta", contentIndex: 0, delta: decision.text, partial: message });
    result.push({ type: "text_end", contentIndex: 0, content: decision.text, partial: message });
  }
  result.push({ type: "done", reason: decision.kind === "tool" ? "toolUse" : "stop", message });
  return result;
};

export function nativeChatProvider() {
  return createProvider({
    id: nativeProviderType, name: nativeProviderName, models: [nativeModel as Model<Api>],
    auth: { apiKey: { name: nativeProviderName, resolve: async () => ({ auth: {} }) } },
    api: { [nativeModelApi]: { stream, streamSimple: stream } },
  });
}

export function registerNativeChatWorker(self: FacetSelf) {
  thingHarness(self, VaultLocalModel);
  self.contribute(ModelProviderCode, [{ kind: VaultLocalModel.name, load: async () => nativeChatProvider() }]);
}
