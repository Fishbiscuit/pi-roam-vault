import assert from "node:assert/strict";
import test from "node:test";
import { deny, type Action, type TerminalInput } from "../adapter.ts";
import { controller } from "../control.ts";

const owner = "owner";
const session = "coding-session";
const candidate = { candidate: "guest-candidate", delta: "diff-digest" };
type Request = Record<string, unknown>;

function setup() {
  const state = {
    now: 1000, boot: "boot-a", status: "Running", commandMode: "offline",
    id: "", job: "", cursor: 0, exited: false, changed: false,
    refuseStart: false, refuseCleanup: false, refuseIO: false,
    invalidPacket: {} as Request,
  };
  const calls: Request[] = [];
  const agent = controller(async (q) => {
    calls.push(q);
    if (q.op === "info") {
      return { state: state.status, commandMode: state.commandMode, vm: "test-vm",
        test: "python3 -m unittest", agentReady: true, agentMode: "provider", revision: "r1",
        changes: ["main.py"], reviewed: false };
    }
    if (q.op === "identify" || q.op === "stopIdentity") return { boot: state.boot };
    if (state.status !== "Running" || q.boot !== state.boot) deny();
    switch (q.op) {
      case "terminalPlan":
        return { body: "Open an isolated guest terminal?", key: "review-key", network: state.commandMode };
      case "terminalStart":
        assert.equal(q.key, "review-key");
        assert.match(String(q.id), /^[a-f0-9]{32}$/);
        assert.ok(!state.id);
        if (state.refuseStart) return { opened: false };
        state.id = String(q.id);
        state.job = String(q.kind);
        state.cursor = 0;
        state.exited = false;
        return { opened: true };
      case "terminalIO":
        assert.equal(q.id, state.id);
        if (state.refuseIO) deny();
        if (Number(q.cursor) > state.cursor) deny();
        state.cursor = Number(q.cursor) + 8;
        return { id: state.id, cursor: state.cursor, output: "guest-pty", state: state.exited ? "exited" : "running",
          ...(state.exited ? { exitCode: 0 } : {}), ...state.invalidPacket };
      case "terminalFinish":
        assert.equal(q.id, state.id);
        state.id = "";
        return state.changed ? { code: 0, diff: "+ reviewed", key: "candidate-key",
          candidate, changed: ["main.py"] } : { code: 0 };
      case "terminalDiscard":
        if (state.refuseCleanup) deny();
        state.id = "";
        return { discarded: true };
      case "adopt":
      case "discard":
        assert.equal(q.key, "candidate-key");
        assert.deepEqual(q.candidate, candidate);
        return q.op === "adopt" ? { adopted: true } : { discarded: true };
      case "stop":
        assert.equal(state.id, "", "terminal should close before stop RPC");
        state.status = "Stopped";
        return {};
      case "read":
        return { text: "checked guest file" };
      default:
        return deny();
    }
  }, () => state.now);
  const requests = (op: string) => calls.filter((q) => q.op === op);
  const review = (action: Action, input = "") => agent.review(owner, action, input);
  const act = async (action: Action, input = "", approve = true) =>
    agent.decide(owner, { ...await review(action, input), approve });
  const bind = async () => {
    assert.deepEqual(await agent.tool(session, { op: "list" }), { pending: "session" });
    await act("connect");
  };
  const start = async (kind = "shell") => {
    const view = await act("terminal", kind);
    assert.ok(view.terminal);
    return view.terminal;
  };
  const io = (input: Partial<TerminalInput> = {}, identity = owner) => agent.terminalIO(identity,
    { id: state.id, input: "", cursor: 0, rows: 24, cols: 80, ...input });
  return { state, agent, calls, requests, review, act, bind, start, io };
}

test("opening a terminal requires a valid session and one exact owner approval", async () => {
  const { agent, bind, requests, review, act, io, state } = setup();
  await assert.rejects(review("terminal", "shell"));
  await assert.rejects(io());
  await bind();
  for (const kind of ["", "/bin/sh", "shell;pwd", "host"]) await assert.rejects(review("terminal", kind));
  await act("terminal", "shell", false);
  assert.equal(requests("terminalStart").length, 0);
  const ticket = await review("terminal", "opencode");
  assert.equal(requests("terminalStart").length, 0);
  await assert.rejects(agent.decide("non-owner", { ...ticket, approve: true }));
  await assert.rejects(agent.decide(owner, { ...ticket, op: "discard-terminal", approve: true }));
  const view = await agent.decide(owner, { ...ticket, approve: true });
  assert.equal(view.terminal?.kind, "opencode");
  assert.equal(state.job, "opencode");
  assert.equal(requests("terminalStart").length, 1);
  assert.equal(requests("terminalStart")[0].until,1801000);
  await assert.rejects(agent.decide(owner, { ...ticket, approve: true }));
  await assert.rejects(review("terminal", "shell"));
});

test("terminal I/O binds each cursor and byte to the approved boot and terminal ID", async () => {
  const { bind, start, io, requests } = setup();
  await bind();
  const { id } = await start();
  const initial = await io();
  assert.deepEqual(initial, { id, cursor: 8, output: "guest-pty", state: "running", reset: false, exitCode: undefined });
  const next = await io({ cursor: initial.cursor, input: "python3 -V\r", rows: 35, cols: 100 });
  assert.equal(next.cursor, 16);
  assert.deepEqual(requests("terminalIO")[1], {
    op: "terminalIO", id, boot: "boot-a", input: "python3 -V\r", cursor: 8, rows: 35, cols: 100,
  });
  await assert.rejects(io({ cursor: 99 }));
  await assert.rejects(io({}, "other"));
  await assert.rejects(io({}, session));
  assert.equal(requests("terminalIO").length, 3);
});

test("a live terminal blocks agent tools and disallows input while a review is outstanding", async () => {
  const { agent, bind, start, requests, io, review, state } = setup();
  await bind();
  await start();
  for (const q of [{ op: "list" }, { op: "read", path: "main.py" }, { op: "test", text: "vault exec pwd" }]) {
    await assert.rejects(agent.tool(session, q));
  }
  assert.equal(requests("read").length + requests("job").length, 0);
  const pending = await review("finish-terminal");
  await assert.rejects(io({ input: "pwd\n" }));
  await io();
  await agent.decide(owner, { ...pending, approve: false });
  await io({ input: "pwd\n" });
  state.exited = true;
  const exited = await io();
  assert.equal(exited.state, "exited");
  assert.equal(exited.exitCode, 0);
  await assert.rejects(io({ input: "another command" }));
});

test("bad terminal input and stale IDs never reach the backend", async () => {
  const { agent, bind, start, io, requests } = setup();
  await bind();
  const first = await start();
  const drop = await agent.review(owner, "discard-terminal");
  await agent.decide(owner, { ...drop, approve: true });
  const second = await start();
  assert.notEqual(first.id, second.id);
  const bad = [
    { id: first.id }, { id: "wrong" }, { cursor: -1 }, { cursor: 0.5 }, { cursor: Number.MAX_SAFE_INTEGER + 1 },
    { rows: 7 }, { rows: 81 }, { cols: 23 }, { cols: 201 }, { input: "x".repeat(2049) },
  ];
  for (const input of bad) await assert.rejects(io(input));
  assert.equal(requests("terminalIO").length, 0);
});

test("untrusted packets fail closed and never fall back to host execution", async () => {
  const { state, agent, bind, start, io, requests, calls } = setup();
  await bind();
  await start();
  state.refuseIO = true;
  const first = calls.length;
  await assert.rejects(io({ input: "uname -a\n" }));
  assert.deepEqual(calls.slice(first).map((call) => call.op), ["terminalIO"]);
  state.refuseIO = false;
  for (const patch of [{ id: "forged" }, { cursor: -1 }, { output: {} }, { state: "host" }, { output: "x".repeat(262145) }]) {
    state.invalidPacket = patch;
    await assert.rejects(io());
  }
  assert.equal(requests("start").length, 0);
  assert.equal(requests("job").length, 0);
  await assert.rejects(agent.tool(session, { op: "test", text: "uname -a" }));
  state.boot = "boot-b";
  await assert.rejects(io());
  assert.equal(requests("terminalIO").at(-1)?.boot, "boot-a");
});

test("finish stages a candidate, and a separate review is needed to update the guest copy", async () => {
  const { state, agent, bind, start, review, act, requests } = setup();
  await bind();
  const { id } = await start();
  state.changed = true;
  await assert.rejects(review("adopt"));
  const reviewFinish = await review("finish-terminal");
  await assert.rejects(agent.decide("another-owner", { ...reviewFinish, approve: true }));
  const finished = await agent.decide(owner, { ...reviewFinish, approve: true });
  assert.equal(finished.terminal, undefined);
  assert.deepEqual(finished.candidate, ["main.py"]);
  assert.match(finished.result ?? "", /review/i);
  assert.equal(requests("terminalFinish")[0]?.id, id);
  assert.equal(requests("adopt").length, 0);
  await assert.rejects(review("pull"));
  await assert.rejects(review("terminal", "shell"));
  const prepareAdopt = await review("adopt");
  assert.match(prepareAdopt.body, /\+ reviewed/);
  await agent.decide(owner, { ...prepareAdopt, approve: false });
  assert.equal(requests("adopt").length, 0);
  const adopted = await act("adopt");
  assert.equal(adopted.candidate, undefined);
  assert.equal(requests("adopt").length, 1);
  await assert.rejects(review("pull"));
});

test("discard and rejection close the terminal and drop proposed changes without adoption", async () => {
  const { state, agent, bind, start, io, requests, act } = setup();
  await bind();
  await start();
  state.changed = true;
  const discarded = await act("discard-terminal");
  assert.equal(discarded.terminal, undefined);
  assert.equal(discarded.candidate, undefined);
  await assert.rejects(io());
  await start();
  await act("finish-terminal");
  const rejected = await act("reject");
  assert.equal(rejected.candidate, undefined);
  assert.equal(requests("terminalDiscard").length, 1);
  assert.equal(requests("discard").length, 1);
  assert.equal(requests("adopt").length, 0);
  assert.ok((await agent.view()).available.includes("terminal"));
});

test("revoke, expiry, stop and controller close clean the terminal and refuse later bytes", async () => {
  for (const reason of ["revoke", "expiry", "stop", "close"] as const) {
    const { state, agent, bind, start, io, requests, act, calls } = setup();
    await bind();
    const { id } = await start();
    if (reason === "expiry") {
      state.now += 1800000;
      await assert.rejects(io({ id }));
    } else if (reason === "close") {
      await agent.close();
    } else {
      await act(reason);
    }
    assert.equal((await agent.view()).terminal, undefined);
    assert.equal(agent.owner(), undefined);
    assert.equal(requests("terminalDiscard").length, 1);
    assert.equal(requests("terminalDiscard")[0]?.id, id);
    if (reason === "stop") assert.ok(calls.findIndex((row) => row.op === "terminalDiscard") < calls.findIndex((row) => row.op === "stop"));
    await assert.rejects(io({ id, input: "uname\n" }));
    assert.equal(requests("terminalIO").length, 0);
  }
});

test("terminal approval cannot survive a boot change, expiry or a disabled terminal mode", async () => {
  for (const reason of ["boot", "expiry", "disabled"] as const) {
    const { state, agent, bind, review, requests } = setup();
    await bind();
    if (reason === "disabled") {
      state.commandMode = "off";
      await assert.rejects(review("terminal", "shell"));
      assert.equal(requests("terminalPlan").length, 0);
      continue;
    }
    const t = await review("terminal", "shell");
    if (reason === "boot") state.boot = "boot-b";
    else state.now += 120000;
    await assert.rejects(agent.decide(owner, { ...t, approve: true }));
    assert.equal((await agent.view()).terminal, undefined);
  }
});
