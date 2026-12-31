import assert from "node:assert/strict";

const piTools = ["read", "write", "edit", "bash", "grep", "find", "ls"];
const openCodeTools = piTools.concat(["shell", "patch", "glob", "list", "apply_patch", "multiedit", "todowrite", "question"]);
const clients = { pi: new Set(piTools), opencode: new Set(openCodeTools) };
const propertyName = /^[A-Za-z][A-Za-z0-9_]{0,63}$/;
const scalarTypes = new Set(["string", "number", "integer", "boolean"]);
const optional = Symbol("optional tool argument");
const exclusive = Symbol("oneOf tool variants");

export function validateClient(client) {
  assert.ok(Object.hasOwn(clients, client));
}

function objectSchema(properties) {
  return { type: "object", properties, required: Object.keys(properties), additionalProperties: false };
}

function schemaType(raw, depth, remaining) {
  assert.ok(raw && typeof raw === "object" && !Array.isArray(raw));
  assert.ok(depth <= 8 && --remaining.nodes >= 0);
  if (Object.hasOwn(raw, "$ref")) {
    // Resolve only named JSON Schema definitions in this tool declaration.
    // The relay never opens local files or follows URLs.
    const match = /^#\/(\$defs|definitions)\/([A-Za-z0-9_.-]{1,80})$/.exec(raw.$ref);
    assert.ok(match && Object.hasOwn(remaining.root[match[1]] ?? {}, match[2]));
    assert.ok(!remaining.refs.has(raw.$ref));
    remaining.refs.add(raw.$ref);
    try { return schemaType(remaining.root[match[1]][match[2]], depth + 1, remaining); }
    finally { remaining.refs.delete(raw.$ref); }
  }
  const type = raw.type;
  if (Array.isArray(type)) {
    assert.ok(type.length >= 2 && type.length <= 5);
    return { anyOf: type.map((variant) => schemaType({ ...raw, type: variant }, depth + 1, remaining)) };
  }
  if (Object.hasOwn(raw, "const") || raw.enum) {
    const values = Object.hasOwn(raw, "const") ? [raw.const] : raw.enum;
    assert.ok(Array.isArray(values) && values.length > 0 && values.length <= 64);
    assert.ok(values.every((value) => value === null || scalarTypes.has(typeof value)));
    // Group unlike literals so each generated variant has one OpenAI-supported type.
    const groups = new Map();
    for (const value of values) {
      const kind = value === null ? "null" : type === "integer" ? "integer" : typeof value;
      assert.ok(!type || kind === type);
      assert.ok(kind !== "integer" || Number.isSafeInteger(value));
      if (!groups.has(kind)) groups.set(kind, []);
      groups.get(kind).push(value);
    }
    const variants = [...groups].map(([kind, allowed]) => ({ type: kind, enum: allowed }));
    return variants.length === 1 ? variants[0] : { anyOf: variants };
  }
  const union = raw.oneOf ?? raw.anyOf;
  if (union) {
    assert.ok(Array.isArray(union) && union.length > 0 && union.length <= 8);
    const variants = union.map((item) => schemaType({ ...(type ? { type } : {}), ...item }, depth + 1, remaining));
    return { anyOf: variants, [exclusive]: Boolean(raw.oneOf) };
  }
  if (raw.allOf) {
    assert.ok(Array.isArray(raw.allOf) && raw.allOf.length > 0 && raw.allOf.length <= 5);
    const { allOf, ...rest } = raw;
    const source = raw.properties ? [{ ...rest, type: "object" }, ...allOf] : allOf;
    const properties = {};
    for (const branch of source) {
      const parsed = schemaType(branch, depth + 1, remaining);
      assert.equal(parsed.type, "object");
      for (const [name, value] of Object.entries(parsed.properties)) {
        if (Object.hasOwn(properties, name)) assert.deepEqual(properties[name], value);
        else properties[name] = value;
      }
    }
    assert.ok(Object.keys(properties).length <= 32);
    return objectSchema(properties);
  }
  if (scalarTypes.has(type) || type === "null") return { type };
  if (type === "array") return { type, items: schemaType(raw.items, depth + 1, remaining) };
  if (type === "object" || !type && raw.properties) {
    const names = Object.keys(raw.properties ?? {});
    const required = raw.required ?? [];
    assert.ok(names.length <= 32 && names.every((key) => propertyName.test(key)));
    assert.ok(Array.isArray(required) && required.every((key) => names.includes(key)));
    assert.ok(!raw.additionalProperties || raw.additionalProperties === true && names.length > 0);
    const properties = Object.fromEntries(names.map((key) => {
      const value = schemaType(raw.properties[key], depth + 1, remaining);
      return [key, required.includes(key) ? value : { anyOf: [value, { type: "null" }], [optional]: true }];
    }));
    return objectSchema(properties);
  }
  throw new Error("Unsupported function schema");
}

function argumentObject(schema) {
  return schema.type === "object" || schema.anyOf?.every(argumentObject);
}

function titleInput(request, history, client) {
  if (client !== "opencode" || request.tools?.length > 0) return null;
  const text = (value) => typeof value === "string" ? value :
    Array.isArray(value) ? value.filter((part) => part?.type === "input_text").map((part) => part.text).join(" ") : "";
  const instructions = [request.instructions,
    ...history.filter((item) => item?.role === "system" || item?.role === "developer").map((item) => text(item.content))]
    .filter((part) => typeof part === "string").join(" ");
  // Recognize the narrow OpenCode title helper, not arbitrary tool-free prompts.
  // A generic local label avoids exposing raw user text or making an account call.
  const title = /\b(?:title generator|generate (?:a |the )?(?:(?:short|brief|concise) )?title for (?:this|the) (?:session|conversation))\b/i;
  if (!title.test(instructions)) return null;
  if (history.some((item) => item?.role !== "user" && item?.role !== "system" && item?.role !== "developer")) return null;
  return "Coding session";
}

export function checkInput(request, model, client = "pi") {
  validateClient(client);
  assert.ok(request && request.model === model && request.stream === true);
  assert.ok(!request.previous_response_id && !request.conversation);
  const history = client === "opencode" && typeof request.input === "string"
    ? [{ role: "user", content: request.input }] : request.input;
  assert.ok(Array.isArray(history) && history.length > 0 && history.length <= 256);
  assert.ok(!history.some((item) => item?.type === "item_reference"));
  assert.ok(typeof request.instructions === "undefined" || typeof request.instructions === "string");
  assert.ok(request.tools === undefined || Array.isArray(request.tools) && request.tools.length <= 64);
  const serialized = JSON.stringify(history);
  assert.ok(!/"type":"(?:input_image|input_file|computer_screenshot)"|"file_id":/.test(serialized));
  if (!request.tools?.length) {
    const auxiliaryTitle = titleInput(request, history, client);
    assert.ok(auxiliaryTitle);
    return { input: [], tools: [], auxiliaryTitle };
  }
  const tools = [];
  const seen = new Set();
  for (const tool of request.tools) {
    if (client === "pi") assert.equal(tool?.type, "function");
    if (client === "pi") assert.ok(clients.pi.has(tool.name));
    if (tool?.type !== "function" || !clients[client].has(tool.name)) continue;
    assert.ok(!seen.has(tool.name));
    seen.add(tool.name);
    const source = tool.parameters ?? { type: "object", properties: {} };
    let parameters;
    try {
      parameters = schemaType(source, 0, { nodes: 200, root: source, refs: new Set() });
      assert.ok(argumentObject(parameters));
    } catch (error) {
      if (client === "pi") throw error;
      continue;
    }
    tools.push({ name: tool.name, parameters });
  }
  assert.ok(tools.length > 0);
  // SDKs can include binary input parts. This relay accepts text and function
  // records only, and the pinned working project is explicitly public.
  const input = JSON.stringify({ input: history, tools });
  assert.ok(Buffer.byteLength(input) <= 768 * 1024);
  assert.ok(!/"type":"(?:input_image|input_file|computer_screenshot)"|"file_id":/.test(input));
  return { input: history, tools };
}

function choiceObject(kind, properties) {
  const fields = { kind: { type: "string", enum: [kind] }, ...properties };
  return { type: "object", properties: fields, required: Object.keys(fields), additionalProperties: false };
}

/** The Codex CLI returns a typed choice. The relay never runs that tool. */
export function decisionSchema(request) {
  return {
    type: "object", additionalProperties: false, required: ["choice"],
    properties: { choice: {
      anyOf: [
        choiceObject("answer", { text: { type: "string" } }),
        ...request.tools.map((tool) => choiceObject("tool", {
          tool: { type: "string", enum: [tool.name] }, arguments: tool.parameters,
        })),
      ],
    } },
  };
}

function decodeArguments(value, schema, depth = 0) {
  assert.ok(depth <= 14);
  if (schema.anyOf) {
    const matches = [];
    for (const branch of schema.anyOf) {
      try {
        const match = decodeArguments(value, branch, depth + 1);
        if (!schema[exclusive]) return match;
        matches.push(match);
      } catch { /* The value may match another permitted variant. */ }
    }
    assert.equal(matches.length, 1);
    return matches[0];
  }
  if (schema.enum) assert.ok(schema.enum.includes(value));
  switch (schema.type) {
    case "null": assert.equal(value, null); return value;
    case "integer": assert.ok(Number.isSafeInteger(value)); return value;
    case "number": assert.ok(Number.isFinite(value)); return value;
    case "string": assert.equal(typeof value, "string"); return value;
    case "boolean": assert.equal(typeof value, "boolean"); return value;
    case "array":
      assert.ok(Array.isArray(value) && value.length <= 1024);
      return value.map((item) => decodeArguments(item, schema.items, depth + 1));
    case "object": {
      assert.ok(value && typeof value === "object" && !Array.isArray(value));
      assert.ok(Object.keys(value).every((name) => Object.hasOwn(schema.properties, name)));
      const present = [];
      for (const [name, property] of Object.entries(schema.properties)) {
        if (!Object.hasOwn(value, name)) {
          assert.ok(property[optional]);
          continue;
        }
        const child = decodeArguments(value[name], property, depth + 1);
        if (child !== null || !property[optional]) present.push([name, child]);
      }
      return Object.fromEntries(present);
    }
    default: throw new Error("Unsupported function arguments");
  }
}

export function decodeChoice(output, request) {
  assert.ok(output && Object.keys(output).length === 1);
  const choice = output.choice;
  assert.ok(choice && typeof choice === "object");
  if (choice.kind === "answer") {
    assert.equal(Object.keys(choice).length, 2);
    return { kind: "answer", text: choice.text, tool: "", argumentsJson: "" };
  }
  assert.equal(choice.kind, "tool");
  assert.equal(Object.keys(choice).length, 3);
  const tool = request.tools.find((entry) => entry.name === choice.tool);
  assert.ok(tool);
  const args = decodeArguments(choice.arguments, tool.parameters);
  return { kind: "tool", tool: tool.name, argumentsJson: JSON.stringify(args), text: "" };
}

export function checkDecision(result, request) {
  assert.ok(result && Object.keys(result).length === 4);
  assert.equal(typeof result.text, "string");
  assert.equal(typeof result.argumentsJson, "string");
  if (result.kind === "answer") {
    assert.ok(result.text.trim() && Buffer.byteLength(result.text) <= 12_000);
    assert.equal(result.tool, "");
    assert.equal(result.argumentsJson, "");
  } else {
    assert.equal(result.kind, "tool");
    assert.equal(result.text, "");
    const tool = request.tools.find((entry) => entry.name === result.tool);
    assert.ok(tool);
    assert.ok(Buffer.byteLength(result.argumentsJson) <= 48 * 1024);
    const args = decodeArguments(JSON.parse(result.argumentsJson), tool.parameters);
    result = { ...result, argumentsJson: JSON.stringify(args) };
  }
  return result;
}
