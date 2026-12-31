const modelTool = { name: "bash", arguments: { command: "printf validated", timeout: 10 } };
const answer = "Accepted the local provider fixture response.";
const auth = (header, prefix = "") => ({ header, prefix });

function openaiResponse(model, followup) {
  const call = { id: "fc_1", type: "function_call", call_id: "call_1", name: modelTool.name,
    arguments: JSON.stringify(modelTool.arguments), status: "completed" };
  const message = { id: "msg_1", type: "message", role: "assistant", status: "completed",
    content: [{ type: "output_text", text: answer, annotations: [] }] };
  const item = followup ? message : call;
  const response = { id: "resp_" + Number(followup), object: "response", status: "completed", model, output: [item] };
  return [
    { type: "response.created", response: { ...response, output: [], status: "in_progress" } },
    { type: "response.output_item.added", output_index: 0, item: followup ? { ...message, content: [] } : { ...call, arguments: "" } },
    { type: "response.output_item.done", output_index: 0, item },
    { type: "response.completed", response },
  ];
}

function openaiChat(model, followup) {
  const delta = followup ? { role: "assistant", content: answer } : { role: "assistant", tool_calls: [{
    index: 0, id: "call_1", type: "function",
    function: { name: modelTool.name, arguments: JSON.stringify(modelTool.arguments) },
  }] };
  return [delta, {}].map((value, index) => ({
    id: "chatcmpl_fixture", object: "chat.completion.chunk", model, created: Math.floor(Date.now() / 1000),
    choices: [{ index: 0, delta: value, finish_reason: index ? followup ? "stop" : "tool_calls" : null }],
  }));
}

function anthropic(model, followup) {
  return [
    { type: "message_start", message: { id: "msg_fixture", type: "message", role: "assistant", model,
      content: [], stop_reason: null, usage: { input_tokens: 8, output_tokens: 0 } } },
    { type: "content_block_start", index: 0, content_block: followup ? { type: "text", text: "" }
      : { type: "tool_use", id: "toolu_1", name: modelTool.name, input: {} } },
    { type: "content_block_delta", index: 0, delta: followup ? { type: "text_delta", text: answer }
      : { type: "input_json_delta", partial_json: JSON.stringify(modelTool.arguments) } },
    { type: "content_block_stop", index: 0 },
    { type: "message_delta", delta: { stop_reason: followup ? "end_turn" : "tool_use", stop_sequence: null },
      usage: { output_tokens: 8 } },
    { type: "message_stop" },
  ];
}

function gemini(_model, followup) {
  return [{
    candidates: [{ index: 0, finishReason: "STOP", content: {
      role: "model", parts: followup ? [{ text: answer }]
        : [{ functionCall: { name: modelTool.name, args: modelTool.arguments } }],
    } }],
    usageMetadata: { promptTokenCount: 8, candidatesTokenCount: 8, totalTokenCount: 16 },
  }];
}

export const fixtures = {
  openai: {
    model: "fixture-gpt", requestModel: true, prefix: "/openai/v1", urlName: "OPENAI_BASE_URL", keyName: "OPENAI_API_KEY",
    apiPath: "/v1/responses", auth: auth("authorization", "Bearer "), format: openaiResponse, events: true,
  },
  anthropic: {
    model: "fixture-claude", requestModel: true, prefix: "/anthropic", urlName: "ANTHROPIC_BASE_URL", keyName: "ANTHROPIC_API_KEY",
    apiPath: "/v1/messages", auth: auth("x-api-key"), format: anthropic, events: true,
  },
  openrouter: {
    model: "fixture/fixture-router", requestModel: true, prefix: "/openrouter/v1", urlName: "OPENROUTER_BASE_URL", keyName: "OPENROUTER_API_KEY",
    apiPath: "/api/v1/chat/completions", auth: auth("authorization", "Bearer "), format: openaiChat, done: true,
  },
  ollama: {
    model: "fixture-ollama:70b-cloud", requestModel: true, prefix: "/ollama/v1", urlName: "OLLAMA_BASE_URL", keyName: "OLLAMA_API_KEY",
    apiPath: "/v1/chat/completions", auth: auth("authorization", "Bearer "), format: openaiChat, done: true,
  },
  gemini: {
    model: "fixture-gemini", prefix: "/gemini/v1beta", urlName: "GOOGLE_GENERATIVE_AI_BASE_URL", keyName: "GEMINI_API_KEY",
    apiPath: "/v1beta/models/fixture-gemini:streamGenerateContent", auth: auth("x-goog-api-key"), format: gemini,
  },
};
export { answer };
