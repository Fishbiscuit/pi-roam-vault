import { Translations, defineFacet } from "@earendil-works/pi-roam/v1";
import {
  MemoryIcon, thingPage, useAction, useMakeState, useMe, useWatch,
  type MakeProps, type ThingSettingsProps,
} from "@earendil-works/pi-roam/v1/web";
import { useEffect, useId, useRef, useState, type KeyboardEvent as ReactKeyboardEvent, type CSSProperties } from "react";
import { VaultLocalModel } from "./native-chat.contract.ts";
import { messages, Vault } from "./contract.ts";
import { profile, type Action, type Review, type View } from "./adapter.ts";
import css from "./vault.module.css";

const labels: Record<Action, string> = {
  start: "Start project",
  fork: "Fork project enrollment",
  connect: "Allow session",
  edit: "Permit edit",
  pull: "Stage snapshot",
  revoke: "Revoke access",
  stop: "Stop VM",
  lock: "Lock volume",
  probe: "Check proxy",
  reject: "Reject request",
  agent: "Run Pi agent",
  command: "Run guest command",
  profile: "Manage Vault profile",
  adopt: "Review changes",
  desktop: "Open AI Vault on Mac",
  forget: "End guest conversation",
  terminal: "Start guest terminal",
  "finish-terminal": "Finish guest terminal",
  "discard-terminal": "Discard terminal changes",
};

const maxInput = 4_000;
const offlineTask = "Run offline compatibility trial";
const offlineContinue = "Continue offline compatibility trial";
const projectAlias = /^[a-z][a-z0-9-]{0,30}$/;

export default defineFacet((_host, self) => {
  thingPage(self, VaultLocalModel, {
    title: messages.message("localTitle"), icon: MemoryIcon, views: [], configuration: true,
    make: { component: MakeLocal },
    settings: { component: LocalHelp },
  });
  thingPage(self, Vault, {
    title: messages.message("title"), icon: MemoryIcon, views: [], configuration: true,
    make: { component: Make }, settings: { component: Settings },
  });
  self.contribute(Translations, messages.translations);
});

function LocalHelp() {
  return <div className={css.enroll}>
    <p>Choose <strong>Pi in Vault · Native</strong> in a session on AI Vault at <code>/workspace</code>.
      Send <strong>Connect</strong> and allow the session in AI Vault.</p>
    <p>Chat routing stays inside Roam. Approved coding tasks run in Ubuntu and can send project data to the configured model provider.</p>
  </div>;
}
function MakeLocal({onState}: MakeProps<Record<string,never>>) {
  const me = useMe();
  const owner = me?.kind === "person" && me.owner;
  useMakeState(onState, () => owner
    ? {kind:"ready",name:"Vault Local",input:{}}
    : {kind:"missing",line:"Only the Pi owner can add Vault Local."}, [owner]);
  return owner ? <LocalHelp/> : null;
}

function Make({ onState, blocked }: MakeProps<ReturnType<typeof profile>>) {
  const me = useMe();
  const [project, setProject] = useState("");
  const helpId = useId();
  const owner = me?.kind === "person" && me.owner;
  useMakeState(onState, () => owner && projectAlias.test(project)
    ? { kind: "ready", name: "AI Vault · " + project, input: profile(project) }
    : { kind: "missing", line: "Enter a configured project alias." }, [owner, project]);
  return owner ? <div className={css.enroll}>
    <label>
      Project alias
      <input
        value={project}
        maxLength={31}
        autoCapitalize="none"
        spellCheck={false}
        disabled={blocked}
        aria-describedby={helpId}
        onChange={event => setProject(event.target.value)}
      />
    </label>
    <p id={helpId}>In the plugin folder on the Mac, enroll the project with <code>python3 configure.py add</code>. Enter the same alias here.</p>
  </div> : null;
}

function Settings(props: ThingSettingsProps<typeof Vault>) {
  const me = useMe();
  return me?.kind === "person" && me.owner && props.held.can.manage
    ? <Panel {...props} key={me.person + props.thing} />
    : null;
}

type Intent = Action | "refresh" | "cancel" | "approve";

function Panel({ held, readOnly }: ThingSettingsProps<typeof Vault>) {
  const ref = held.can.manage!;
  const { run } = useAction(ref);
  const { run: runActivity } = useAction(ref);
  const { run: runTerminal } = useAction(ref);
  const revision = useWatch(ref.revision);
  const [view, setView] = useState<View>();
  const [ticket, setTicket] = useState<Review>();
  const [reviewedDesktopAction, setReviewedDesktopAction] = useState<string>();
  const [desktopResult, setDesktopResult] = useState<{action:string;value:string}>();
  const [busy, setBusy] = useState<Intent>();
  const [error, setError] = useState<"action" | "refresh">();
  const [taskDraft, setTask] = useState<string>();
  const [commandDraft, setCommand] = useState<string>();
  const actionBusy = Boolean(busy && busy !== "refresh");

  // Keep one request in flight, including calls queued between React renders.
  const inFlight = useRef(false);
  const terminalRead = useRef<Promise<unknown> | undefined>(undefined);

  async function act(intent: Intent, input = "") {
    if (inFlight.current || (readOnly && intent !== "refresh")) return;
    if ((intent === "approve" || intent === "cancel") && !ticket) return;
    inFlight.current = true;
    setBusy(intent);
    try {
      await terminalRead.current?.catch(() => {});
      const result = await run(c => {
        if (intent === "refresh") return ref.inspect({}, c);
        if (intent === "approve" || intent === "cancel") {
          return ref.decide({ op: ticket!.op, token: ticket!.token, approve: intent === "approve" }, c);
        }
        return ref.review({ op: intent, input }, c);
      });
      if (result.kind !== "done") throw new Error("Request was not completed");
      const response = JSON.parse(result.value) as Review | View;
      if ("token" in response) {
        setReviewedDesktopAction(intent === "desktop" ? input : undefined);
        setTicket(response);
      } else {
        if (intent === "approve") {
          if (ticket?.op === "agent") setTask(undefined);
          if (ticket?.op === "command") setCommand(undefined);
          if (ticket?.op === "desktop" && response.result) {
            setDesktopResult({action:reviewedDesktopAction ?? "",value:response.result});
          }
        }
        setView(response);
        setTicket(undefined);
      }
      setError(undefined);
    } catch {
      if (intent !== "refresh") setTicket(undefined);
      setError(intent === "refresh" ? "refresh" : "action");
    } finally {
      inFlight.current = false;
      setBusy(undefined);
    }
  }

  async function readActivity(): Promise<View["activity"]> {
    const result = await runActivity(c => ref.activity({}, c));
    if (result.kind !== "done") throw new Error("Activity is unavailable");
    const response = JSON.parse(result.value) as { activity?: View["activity"] };
    if (!Array.isArray(response.activity)) throw new Error("Invalid activity response");
    return response.activity;
  }

  async function terminalIO(request: TerminalRequest): Promise<TerminalReply> {
    if (inFlight.current || terminalRead.current) throw new Error("An owner action is in progress");
    const pending = runTerminal(c => ref.terminalIO(request, c));
    terminalRead.current = pending;
    try {
      const result = await pending;
      if (result.kind !== "done") throw new Error("Terminal is unavailable");
      const reply = JSON.parse(result.value) as TerminalReply;
      if (reply.id !== request.id || !["running", "exited"].includes(reply.state)
          || !Number.isSafeInteger(reply.cursor) || reply.cursor < 0
          || typeof reply.output !== "string" || reply.output.length > 262_144
          || (!reply.reset && reply.cursor < request.cursor)) throw new Error("Invalid terminal response");
      return reply;
    } finally {
      terminalRead.current = undefined;
    }
  }

  const status = view?.state;
  const refresh = useRef(() => { void act("refresh"); });
  useEffect(() => { refresh.current = () => { void act("refresh"); }; });
  // A revision from the worker or an owner action triggers inspection without replacing a review in progress.
  useEffect(() => {
    if (ticket || actionBusy) return;
    const timer = setTimeout(() => refresh.current(), revision ? 450 : 30);
    return () => clearTimeout(timer);
  }, [revision, ticket, actionBusy]);

  const broken = status === "Broken";
  const managementResult = desktopResult?.value === view?.result ? desktopResult : undefined;
  const nativeAction = reviewedDesktopAction
    ? nativeManagement.find(item => item.id === reviewedDesktopAction) : undefined;
  const reviewLabel = ticket && (nativeAction?.review ?? (reviewedDesktopAction ? "Review Mac action" : labels[ticket.op]));
  const confirmLabel = ticket && (nativeAction?.confirm
    ?? (reviewedDesktopAction ? "Confirm Mac action" : "Confirm " + labels[ticket.op].toLowerCase()));

  return <section className={css.vault} aria-label="AI Vault">
    <header className={css.top}>
      <div>
        <p className={css.eyebrow}>AI Vault</p>
        <h2>{view?.alias ?? "Project controls"}</h2>
      </div>
      <span className={css.status} data-state={status} role="status">
        {busy ? (busy === "approve" ? "Applying approval…" : "Checking…") : status ?? "Waiting for status"}
      </span>
    </header>
    {error && <p className={css.alert} role="alert">
      {error === "refresh" ? "Status is unavailable. Refresh to try again." : "The request did not complete. Refresh to check its status before retrying."}
    </p>}
    {ticket ? <section className={css.section} aria-label="Owner review">
      <h3>{reviewLabel}</h3>
      <pre tabIndex={0}>{ticket.body}</pre>
      <div className={css.actions}>
        <button type="button" disabled={Boolean(busy)} onClick={() => void act("cancel")}>Cancel</button>
        <button type="button" className={css.primary} disabled={Boolean(busy) || readOnly} onClick={() => void act("approve")}>
          {confirmLabel}
        </button>
      </div>
    </section> : view && <>
      <p className={css.machine}>{view.vm} <span>·</span> Copy mode <span>·</span> No host mounts</p>
      {(view.cpus !== undefined || view.telemetry) && <Resources view={view} />}
      <section className={css.section} aria-label="Project controls">
        <h3>{broken ? "VM needs repair" : view.pending ? "Session request" : view.edit ? "Review requested" : view.permitted ? "Edit permitted"
          : status === "Locked" ? "Volume locked" : status === "New" ? "Create an Ubuntu VM" : "Project controls"}</h3>
        {broken && <p className={css.alert}>Guest work is paused. Review repair for this VM, then wait for it to report Stopped before starting it again.</p>}
        {status === "Locked" && <p>Unlock the encrypted volume in AI Vault on the Mac, then refresh here.</p>}
        {status === "New" && <p>Start the project from an existing stopped template in the unlocked volume. Review the file list before copying.</p>}
        {!broken && view.session && <p>Session <code className={css.inline}>{view.session.slice(-10)}</code>{view.expires ? " · until " + time(view.expires) : ""}</p>}
        {!broken && view.pending && <p>Confirm the requesting session before granting access. Approve only a session you recognize.</p>}
        {!broken && view.edit && <p><code className={css.inline}>{view.edit}</code></p>}
        {!broken && view.permitted && <p>Repeat the approved edit to <code className={css.inline}>{view.permitted}</code> within two minutes.</p>}
        {status === "Running" && !view.session && !view.pending && <p>Select this machine and Pi in Vault · Native in the session, then send Connect.</p>}
        {!readOnly && !broken && <div className={css.actions}>{view.available
          .filter(op => !["agent", "command", "profile", "desktop", "forget", "terminal", "finish-terminal", "discard-terminal", "fork"].includes(op))
          .map(op => <button type="button" disabled={Boolean(busy)} key={op}
            className={(op === "start" || op === "connect" || op === "edit" || op === "pull" || op === "adopt") ? css.primary : undefined}
            onClick={() => void act(op)}>{op === "start" && status === "New" ? "Create and copy"
              : op === "reject" && view.candidate?.length && !view.pending && !view.edit ? "Discard guest changes" : labels[op]}
          </button>)}</div>}
        {!readOnly && status === "Stopped" && view.available.includes("fork")
          && <ProjectFork alias={view.alias} busy={Boolean(busy)} act={act} />}
      </section>
      {!readOnly && <DesktopActions view={view} busy={Boolean(busy)} act={act}
        result={managementResult ?? (broken && view.result ? {action:"",value:view.result} : undefined)} />}
      {!broken && <GuestWork view={managementResult ? {...view,result:undefined} : view} readOnly={readOnly} busy={Boolean(busy)}
        task={taskDraft ?? (view.request?.op === "agent" ? view.request.input : "")}
        setTask={setTask}
        command={commandDraft ?? (view.request?.op === "command" ? view.request.input : "")}
        setCommand={setCommand} act={act} />}
      <section className={css.section} aria-label="Workspace">
        <h3>Workspace</h3>
        <p>{view.count ?? 0} files · Proxy {view.service || "off"} · {view.testCode === undefined ? "Tests pending"
          : view.testCode === 0 ? "Tests passed" : "Tests failed"}</p>
        <code className={css.command}>{view.test}</code>
        {Boolean(view.changes?.length) && <ul className={css.files}>
          {view.changes!.map(name => <li key={name}><code className={css.inline}>{name}</code></li>)}
        </ul>}
        {view.review && <p>Last staged snapshot · <code className={css.inline}>{view.review}</code>
          <br />Verify the saved files on the Mac with <code className={css.inline}>python3 configure.py review {view.alias}</code>.</p>}
      </section>
    </>}
    {view && !broken && Boolean(view.profiles?.length) && <ProfileWork view={view} readOnly={readOnly}
      busy={Boolean(ticket || busy)} act={act} />}
    {view && !broken && (view.terminal || ["offline", "network"].includes(view.commandMode ?? "")) && <TerminalPanel
      key={view.terminal?.id ?? "new-terminal"} view={view} readOnly={readOnly}
      blocked={Boolean(ticket || busy)} act={act} exchange={terminalIO} />}
    {view && status !== "Locked" && <Activity view={view} readActivity={readActivity}
      follow={status === "Running" || busy === "approve"} running={busy === "approve"} />}
    {!ticket && <div className={css.actions}>
      <button type="button" disabled={Boolean(busy)} onClick={() => void act("refresh")}>Refresh</button>
    </div>}
  </section>;
}

const time = (ms: number) => new Date(ms).toLocaleTimeString();

function Resources({ view }: { view: View }) {
  const metrics = [
    view.cpus !== undefined && ["Virtual CPUs", String(view.cpus)],
    view.memoryMiB !== undefined && ["Assigned RAM", view.memoryMiB + " MiB"],
    view.diskMiB !== undefined && ["Allocated disk", view.diskMiB + (view.capacityMiB === undefined ? " MiB" : " / " + view.capacityMiB + " MiB")],
    view.telemetry && ["Guest RAM used", view.telemetry.usedMiB + " / " + view.telemetry.totalMiB + " MiB"],
    view.telemetry && ["Guest load (1 min)", view.telemetry.load.toFixed(2)],
  ];
  return <dl className={css.stats} aria-label="VM resources">
    {metrics.map(metric => metric && <div key={metric[0]}><dt>{metric[0]}</dt><dd>{metric[1]}</dd></div>)}
  </dl>;
}

type GuestWorkProps = {
  view: View;
  readOnly?: boolean;
  busy: boolean;
  task: string;
  setTask: (value: string) => void;
  command: string;
  setCommand: (value: string) => void;
  act: (intent: Intent, input?: string) => Promise<void>;
};

function GuestWork({ view, readOnly, busy, task, setTask, command, setCommand, act }: GuestWorkProps) {
  const agentAvailable = view.available.includes("agent");
  const commandAvailable = view.available.includes("command");
  const scripted = view.agentMode === "offline";
  const conversation = view.conversation;
  const nextOfflineTask = conversation ? offlineContinue : offlineTask;
  const taskHelpId = useId();
  const commandHelpId = useId();
  return <section className={css.section} aria-label="Guest work">
    <h3>Guest work</h3>
    {(view.runtime || view.agentMode) && <p>{[view.runtime, view.agentMode].filter(Boolean).join(" · ")}</p>}
    {view.agentReady === false && <p>Pi coding agent is unavailable. Set up the Linux guest runtime in the local plugin configuration.</p>}
    {view.agentReady === true && view.state !== "Running" && !readOnly
      && <p>Start the VM and allow the requesting session to enable the guest agent.</p>}
    {conversation && <div className={css.conversation}>
      <h4>Guest conversation</h4>
      <p>{conversation.mode === "offline" ? "Offline trial" : "Provider session"} · {conversation.turn} completed {conversation.turn === 1 ? "turn" : "turns"}</p>
      <p>Pi resumes with the transcript stored in this VM. End the conversation before starting an unrelated task or changing what is shared with the provider.</p>
      {!readOnly && view.available.includes("forget") && <button type="button" disabled={busy} onClick={() => void act("forget")}>
        {labels.forget}
      </button>}
    </div>}
    {view.request && <p>Pending request from this Roam session. Review it before running.</p>}
    {view.request && ((view.request.op === "agent" && (!agentAvailable || scripted))
      || (view.request.op === "command" && !commandAvailable) || readOnly) && <pre tabIndex={0}>{view.request.input}</pre>}
    {(agentAvailable || commandAvailable) && <p>Approved work runs on a separate project copy inside Ubuntu. Task text and output shown here appear in Roam on the Mac.</p>}
    {!readOnly && agentAvailable && scripted && <div className={css.form}>
      <p>The offline trial runs a fixed set of coding steps with a scripted model.</p>
      <button type="button" disabled={busy} onClick={() => void act("agent", nextOfflineTask)}>{nextOfflineTask}</button>
    </div>}
    {!readOnly && agentAvailable && !scripted && <form className={css.form} onSubmit={event => {
      event.preventDefault();
      if (task.trim()) void act("agent", task);
    }}>
      <label>{conversation ? "Next Pi message" : "Pi coding task"} <textarea rows={3} maxLength={maxInput} required disabled={busy}
        value={task} aria-describedby={taskHelpId} onChange={event => setTask(event.target.value)} /></label>
      <p id={taskHelpId}>{view.agentMode === "provider"
        ? "The guest uses the configured provider through the proxy. Requests may send project data and incur charges."
        : "The owner reviews the task before Pi launches in the guest."}</p>
      <button type="submit" disabled={busy || !task.trim()}>{conversation ? "Continue Pi agent" : labels.agent}</button>
    </form>}
    {!readOnly && commandAvailable && <form className={css.form} onSubmit={event => {
      event.preventDefault();
      if (command.trim()) void act("command", command);
    }}>
      <label>Guest command <textarea rows={2} maxLength={maxInput} required spellCheck={false} autoCapitalize="none" disabled={busy}
        value={command} aria-describedby={commandHelpId} onChange={event => setCommand(event.target.value)} /></label>
      <p id={commandHelpId}>{view.commandMode === "network"
        ? "Guest networking is enabled for approved commands."
        : view.commandMode === "offline" ? "The profile is configured for offline commands."
          : "Review the command before it runs in the project VM."}</p>
      <button type="submit" disabled={busy || !command.trim()}>{labels.command}</button>
    </form>}
    {Boolean(view.candidate?.length) && <div className={css.result}>
      <h4>Guest changes awaiting review</h4>
      <ul className={css.files}>{view.candidate?.map(name => <li key={name}><code className={css.inline}>{name}</code></li>)}</ul>
      <p>Use Review changes to inspect the diff before updating the guest workspace. Run <code className={css.inline}>vault test</code> before staging a pull.</p>
    </div>}
    {view.result && <div className={css.result}>
      <h4>Latest guest output</h4>
      <pre tabIndex={0}>{view.result}</pre>
    </div>}
  </section>;
}

const nativeManagement = [
  {id:"linux/repair-current", button:"Review repair for this VM", review:"Review current VM repair", confirm:"Confirm current VM repair", result:"VM repair result"},
  {id:"linux/list", button:"List Linux VMs", review:"Review Linux VM inventory", confirm:"Confirm VM inventory", result:"Linux VM inventory"},
  {id:"keys/list", button:"Check credential status", review:"Review credential status check", confirm:"Confirm credential status check", result:"Credential status"},
  {id:"linux/stop-running", button:"Review stopping running VMs", review:"Review Linux VM shutdown", confirm:"Confirm VM shutdown", result:"VM shutdown result"},
] as const;

function DesktopActions({ view, busy, act, result }: {
  view: View;
  busy: boolean;
  act: GuestWorkProps["act"];
  result?: {action:string;value:string};
}) {
  const actions = view.desktopActions ?? [];
  const [selection, setSelection] = useState("");
  const enabled = view.available.includes("desktop");
  const broken = view.state === "Broken";
  const native = nativeManagement.filter(item => (!broken || item.id !== "linux/stop-running")
    && (broken || item.id !== "linux/repair-current") && actions.some(action => action.id === item.id));
  const local = broken ? [] : actions.filter(action => !nativeManagement.some(item => item.id === action.id));
  const selected = local.find(action => action.id === selection);
  const resultTitle = nativeManagement.find(item => item.id === result?.action)?.result ?? "Management result";
  const canOpenDesktop = enabled && !broken;
  if (!enabled && !actions.length && !result) return null;
  return <section className={css.section} aria-label="Vault management">
    <h3>Vault management</h3>
    {!enabled && actions.length > 0 && <p>{view.session ? "Revoke the active session to use management controls."
      : view.pending ? "Resolve the pending session request first." : "Management actions are unavailable."}</p>}
    {native.length > 0 && <div className={css.managementBlock}>
      <h4>In Roam</h4>
      {native.some(item => item.id === "keys/list") && <p>Credential status shows whether supported keys are present in Keychain. Values stay on the Mac.</p>}
      {native.some(item => item.id === "linux/stop-running") && <p>Stopping running VMs interrupts work on the exact machines listed for approval.</p>}
      {native.some(item => item.id === "linux/repair-current") && <p>Repair force-stops this VM and retains its disk. This approval is completed here in Roam.</p>}
      <div className={css.actions}>{native.map(item => <button key={item.id} type="button" disabled={!enabled || busy}
        className={item.id === "linux/repair-current" ? css.primary : undefined}
        onClick={() => void act("desktop", item.id)}>{item.button}</button>)}</div>
    </div>}
    {(!broken && (local.length > 0 || canOpenDesktop)) && <div className={css.managementBlock}>
      <h4>On the server Mac</h4>
      <p>Setup, credential changes and targeted VM maintenance continue in AI Vault’s native dialogs on the Mac.</p>
      {canOpenDesktop && <div className={css.actions}>
        <button type="button" disabled={busy} onClick={() => void act("desktop")}>{labels.desktop}</button>
      </div>}
      {local.length > 0 && <details className={css.desktop}>
        <summary>Choose a Mac action</summary>
        <form className={css.form} onSubmit={event => {
          event.preventDefault();
          if (enabled && !busy && selected) void act("desktop", selected.id);
        }}>
          <label>AI Vault action <select value={selected?.id ?? ""} required disabled={!enabled || busy}
            onChange={event => setSelection(event.target.value)}>
            <option value="" disabled>Choose an action</option>
            {local.map(action => <option key={action.id} value={action.id}>{action.label}</option>)}
          </select></label>
          {selected && <p>Confirm the exact action on the Mac. A Terminal launch can use a separate project folder.</p>}
          <button type="submit" disabled={!enabled || busy || !selected}>Review Mac action</button>
        </form>
      </details>}
    </div>}
    {result && <div className={css.result}>
      <h4>{resultTitle}</h4>
      <pre tabIndex={0}>{result.value}</pre>
    </div>}
  </section>;
}

function ProjectFork({ alias, busy, act }: {
  alias: string;
  busy: boolean;
  act: GuestWorkProps["act"];
}) {
  const [newAlias, setNewAlias] = useState("");
  const help = useId();
  const valid = projectAlias.test(newAlias) && newAlias !== alias;
  return <details className={css.desktop}>
    <summary>Fork project enrollment</summary>
    <p>Enroll the current Mac project source under a new alias. The stopped VM and its guest files stay in place. Agent settings, relays and session grants are separate.</p>
    <form className={css.form} onSubmit={event => {
      event.preventDefault();
      if (valid && !busy) void act("fork", newAlias);
    }}>
      <label>New project alias <input type="text" value={newAlias} maxLength={31} spellCheck={false}
        autoCapitalize="none" required pattern="[a-z][a-z0-9\-]{0,30}" disabled={busy}
        aria-describedby={help} onChange={event => setNewAlias(event.target.value)} /></label>
      <p id={help}>Use a fresh alias that starts with a letter and contains lowercase letters, digits or hyphens. Add a new Roam machine with this alias after approval and review Start there separately.</p>
      {newAlias === alias && <p className={css.profileWarning}>Choose a different alias for the fork.</p>}
      <button type="submit" disabled={!valid || busy}>Review fork</button>
    </form>
  </details>;
}

type ProfileOperation = "run" | "stop" | "pull" | "repair";

type EnrolledProfile = {
  alias: string;
  mode: string;
  title?: string;
  scope?: "project" | "second" | "shared";
  vm?: string;
  state?: string;
  status?: string;
  repairAvailable?: boolean;
};

const profileModes: Record<string, {label:string;actions:readonly ProfileOperation[];access:string;writable?:boolean}> = {
  "linux-copy": {
    label:"Linux project copy", actions:["run","stop","pull","repair"],
    access:"The VM keeps a copy of the enrolled folder. A reviewed pull stages guest changes separately.",
  },
  live: {
    label:"Linux live folder", actions:["run","stop","repair"], writable:true,
    access:"The VM can write to the entire enrolled folder. Writes take effect on the Mac immediately.",
  },
  macos: {
    label:"Experimental macOS project copy", actions:["run","stop","pull"],
    access:"The VM uses a copy of the enrolled folder. It requires a prepared macOS template.",
  },
  "ephemeral-empty": {
    label:"Empty throwaway Linux", actions:["run"],
    access:"The VM starts without project files and is removed when the command exits.",
  },
  "ephemeral-copy": {
    label:"Throwaway Linux project copy", actions:["run"],
    access:"The VM uses a temporary project copy. Supported changes can be staged when the command exits.",
  },
  "ephemeral-live": {
    label:"Throwaway Linux live folder", actions:["run"], writable:true,
    access:"The VM is temporary. Its writes to the enrolled folder take effect on the Mac immediately.",
  },
};

const profileOperations: Record<ProfileOperation,string> = {
  run:"Run", stop:"Stop VM", pull:"Review pull", repair:"Repair broken VM",
};

function ProfileWork({ view, readOnly, busy, act }: {
  view: View;
  readOnly?: boolean;
  busy: boolean;
  act: GuestWorkProps["act"];
}) {
  const profiles: EnrolledProfile[] = view.profiles ?? [];
  const [selected, setSelected] = useState("");
  const [operation, setOperation] = useState<ProfileOperation | "">("");
  const active = profiles.find(profile => profile.alias === selected);
  const mode = active && Object.hasOwn(profileModes, active.mode) ? profileModes[active.mode] : undefined;
  const repairAvailable = active?.repairAvailable === true;
  const profileState = repairAvailable ? "Broken" : active?.state ?? active?.status;
  const actions = (mode?.actions ?? []).filter(action => action === "repair" ? repairAvailable : profileState !== "Broken");
  const available = view.available.includes("profile") && !readOnly && view.state !== "Locked";
  const canReview = Boolean(active && operation && actions.includes(operation) && available && !busy);
  const actionId = useId();
  const accessId = useId();
  const scope = active?.scope;
  return <section className={css.section} aria-label="Vault profiles">
    <h3>Vault profiles</h3>
    <p>Run a locally enrolled command, manage its VM, or stage a reviewed pull where the profile supports it.</p>
    {!available && !readOnly && <p>{view.state === "Locked" ? "Unlock the Vault on the Mac and refresh to use profiles."
      : view.session ? "Revoke the active Roam session before running a separate profile."
        : view.pending ? "Resolve the pending Roam session request first." : "Profile actions are unavailable."}</p>}
    <form className={css.form} onSubmit={event => {
      event.preventDefault();
      if (active && canReview) void act("profile", active.alias + " " + operation);
    }}>
      <label>Profile <select value={active?.alias ?? ""} disabled={busy} onChange={event => {
        setSelected(event.target.value);
        setOperation("");
      }}>
        <option value="" disabled>Choose a profile</option>
        {profiles.map(profile => <option value={profile.alias} key={profile.alias}>
          {profile.alias} · {profile.title || (Object.hasOwn(profileModes, profile.mode) ? profileModes[profile.mode].label : profile.mode)}
        </option>)}
      </select></label>
      {active && mode && <div className={css.profileAccess} id={accessId} data-writable={mode.writable === true}>
        <strong>{mode.writable ? "Writable Mac folder" : mode.label}</strong>
        <p>{mode.access}</p>
        {scope === "shared" && <p>Profiles in this group use the same VM and enrolled folder. Stopping it interrupts work for the entire group.</p>}
        {scope === "second" && <p>Actions target this separate named VM. The primary project VM has its own lifecycle.</p>}
        {active.vm && <p>VM <code className={css.inline}>{active.vm}</code>{profileState ? " · " + profileState : ""}</p>}
      </div>}
      {active && !mode && <p>This profile mode has no supported actions here.</p>}
      {active && mode && profileState === "Broken" && !actions.length && <p>Use AI Vault on the Mac to repair this profile’s VM.</p>}
      {active && actions.length > 0 && !readOnly && <>
        <label htmlFor={actionId}>Action</label>
        <select id={actionId} value={operation} disabled={busy || !available} aria-describedby={accessId} onChange={event => {
          const next = event.target.value as ProfileOperation;
          setOperation(actions.includes(next) ? next : "");
        }}>
          <option value="" disabled>Choose an action</option>
          {actions.map(action => <option key={action} value={action}>{profileOperations[action]}</option>)}
        </select>
        {operation === "run" && mode?.writable && <p className={css.profileWarning}>Use a dedicated folder and trusted project code. Review the exact run before allowing writes.</p>}
        {operation === "pull" && <p>Pull stages a separate snapshot for inspection. Applying it takes a separate local action.</p>}
        {operation === "repair" && <p className={css.profileWarning}>Repair force-stops this VM and keeps its disk. Check the exact target before confirming.</p>}
        <button type="submit" className={css.primary} disabled={!canReview}>Review profile action</button>
      </>}
    </form>
  </section>;
}

type ActivityProps = {
  view: View;
  readActivity: () => Promise<View["activity"]>;
  follow: boolean;
  running: boolean;
};

function Activity({ view, readActivity, follow, running }: ActivityProps) {
  const [filter, setFilter] = useState<"all" | "blocked" | "proxy" | "tool">("all");
  const [live, setLive] = useState<{ baseline: View["activity"]; activity: View["activity"] }>();
  const section = useRef<HTMLElement>(null);
  const settings = useRef({ readActivity, baseline: view.activity, running });
  useEffect(() => { settings.current = { readActivity, baseline: view.activity, running }; });

  useEffect(() => {
    if (!follow || !section.current) return;
    let stopped = false;
    let visible = typeof IntersectionObserver === "undefined";
    let inFlight = false;
    let failures = 0;
    let timer: number | undefined;
    const active = () => visible && document.visibilityState === "visible" && document.hasFocus();

    function schedule(delay: number) {
      window.clearTimeout(timer);
      if (!stopped && !inFlight && active()) timer = window.setTimeout(poll, delay);
    }

    async function poll() {
      if (stopped || inFlight || !active()) return;
      inFlight = true;
      const { readActivity, baseline } = settings.current;
      try {
        const activity = await readActivity();
        if (!stopped) setLive({ baseline, activity });
        failures = 0;
      } catch {
        failures = Math.min(3, failures + 1);
      } finally {
        inFlight = false;
        const interval = settings.current.running ? 2_500 : 10_000;
        schedule(Math.min(60_000, interval * 2 ** failures));
      }
    }

    function wake() {
      schedule(failures ? Math.min(60_000, 10_000 * 2 ** failures) : 1_500);
    }

    const observer = typeof IntersectionObserver === "undefined" ? undefined
      : new IntersectionObserver(entries => {
        visible = entries.some(entry => entry.isIntersecting);
        wake();
      });
    observer?.observe(section.current);
    document.addEventListener("visibilitychange", wake);
    window.addEventListener("focus", wake);
    window.addEventListener("blur", wake);
    wake();
    return () => {
      stopped = true;
      window.clearTimeout(timer);
      observer?.disconnect();
      document.removeEventListener("visibilitychange", wake);
      window.removeEventListener("focus", wake);
      window.removeEventListener("blur", wake);
    };
  }, [follow]);

  const logs = live && live.baseline === view.activity ? live.activity : view.activity;
  const rows = [
    ...view.events.map(({ time, label, blocked }, index) => ({
      key: "roam-" + time + "-" + index, time, title: label, detail: "",
      kind: blocked ? "blocked" : /^(Guest Pi · |Read · |Edited · |Tests · |Listed project files$)/.test(label)
        ? "tool" : label.startsWith("Proxy ") ? "proxy" : "session",
      source: "Roam",
    })),
    ...(logs ?? []).flatMap((log, index) => {
      const key = "vault-" + log.time + "-" + index;
      const denialCount = log.blocked ? (log.partial ? "At least " : "") + log.blocked + " blocked "
        + (log.blocked === 1 ? "request" : "requests") : "";
      const status = log.state === "open" ? "No end recorded" : "Exit " + log.status;
      return [{
        key, time: log.endedAt ?? log.time, title: log.where === "pull" ? "Snapshot pull" : "Vault session",
        detail: [log.proxy ? "Proxy enabled" : "No built-in proxy for this command", status, denialCount, log.partial ? "Earlier events omitted" : ""]
          .filter(Boolean).join(" · "),
        kind: log.blocked && !log.details?.some(item => item.kind === "blocked") ? "blocked" : "session",
        source: "AI Vault",
      }, ...(log.details ?? []).map((event, eventIndex) => ({
        ...event, key: key + "-" + event.time + "-" + eventIndex, source: "AI Vault",
      }))];
    }),
  ].sort((a, b) => b.time - a.time);
  const visible = rows.filter(row => filter === "all" || row.kind === filter);
  const filters = [["all", "All"], ["blocked", "Blocked"], ["proxy", "Proxy"], ["tool", "Tools"]] as const;

  return <section ref={section} className={css.section} aria-label="Activity">
    <div className={css.sectionBar}>
      <h3>Activity</h3>
      <div className={css.filters} role="group" aria-label="Filter activity">
        {filters.map(([value, name]) => <button key={value} type="button"
          aria-pressed={filter === value} onClick={() => setFilter(value)}>{name}</button>)}
      </div>
    </div>
    <p>Recorded Roam and AI Vault events. Sensitive route segments and tool arguments stay out of this view.</p>
    {visible.length > 0 ? <ol className={css.timeline} tabIndex={0} aria-label="Recent events">
      {visible.slice(0, 48).map(event => <li key={event.key} className={event.kind === "blocked" ? css.blocked : undefined}>
        <time dateTime={new Date(event.time).toISOString()}>{time(event.time)}</time>
        <span className={css.source}>{event.source}</span>
        <div><strong>{event.title}</strong>{event.detail && <span className={css.activityDetail}>{event.detail}</span>}</div>
      </li>)}
    </ol> : <p>{filter === "all" ? "No activity recorded." : "No matching events recorded."}</p>}
  </section>;
}

type TerminalRequest = { id:string; input:string; cursor:number; rows:number; cols:number };
type TerminalReply = {
  id:string; output:string; cursor:number; reset?:boolean; state:"running" | "exited"; exitCode?:number;
};

const terminalDefault = { rows: 24, cols: 90 };
const terminalInputLimit = 2_048;
const terminalQueueLimit = 8_192;
const terminalScrollbackLimit = 200;
const ansiPalette = [
  "#17222a", "#ff817c", "#9ce39b", "#f2d289", "#88b8ff", "#dc9ded", "#84ddd9", "#e3ebf0",
  "#78909e", "#ffa6a0", "#baf4b8", "#fee6a5", "#b4d1ff", "#f5b8f8", "#baf4f0", "#ffffff",
];

type Ink = { fg?:string; bg?:string; bold?:boolean; faint?:boolean; italic?:boolean; underline?:boolean; inverse?:boolean; strike?:boolean };
type Glyph = { text:string; ink:Ink; width:0|1|2 };
type Line = Array<Glyph | undefined>;

function ansiColor(index: number) {
  if (index < 0 || index > 255) return undefined;
  if (index < 16) return ansiPalette[index];
  if (index >= 232) {
    const gray = 8 + (index - 232) * 10;
    return `rgb(${gray},${gray},${gray})`;
  }
  const cube = index - 16;
  const level = (n: number) => n ? n * 40 + 55 : 0;
  return `rgb(${level(Math.floor(cube / 36))},${level(Math.floor(cube / 6) % 6)},${level(cube % 6)})`;
}

function glyphWidth(text: string): 0 | 1 | 2 {
  if (/\p{Mark}/u.test(text)) return 0;
  const n = text.codePointAt(0)!;
  return n >= 0x1100 && (
    n <= 0x115f || n === 0x2329 || n === 0x232a || (n >= 0x2e80 && n <= 0xa4cf)
    || (n >= 0xac00 && n <= 0xd7a3) || (n >= 0xf900 && n <= 0xfaff)
    || (n >= 0xfe10 && n <= 0xfe6f) || (n >= 0xff01 && n <= 0xff60)
    || (n >= 0xffe0 && n <= 0xffe6) || (n >= 0x1f300 && n <= 0x1faff)
    || (n >= 0x20000 && n <= 0x3fffd)
  ) ? 2 : 1;
}

class TerminalGrid {
  rows: number;
  cols: number;
  lines: Line[];
  history: Line[] = [];
  row = 0;
  col = 0;
  top = 0;
  bottom: number;
  saved = { row: 0, col: 0, ink: {} as Ink };
  ink: Ink = {};
  pendingWrap = false;
  originMode = false;
  autoWrap = true;
  cursorVisible = true;

  constructor(rows: number, cols: number) {
    this.rows = rows;
    this.cols = cols;
    this.bottom = rows - 1;
    this.lines = Array.from({ length: rows }, () => []);
  }

  size(rows: number, cols: number) {
    if (rows < this.rows && this.row >= rows) {
      const removed = this.row - rows + 1;
      this.keep(this.lines.splice(0, removed));
      this.row -= removed;
    }
    this.lines.length = Math.min(this.lines.length, rows);
    while (this.lines.length < rows) this.lines.push([]);
    for (const line of this.lines) {
      if (line.length > cols) line.length = cols;
      if (line[cols - 1]?.width === 2) line[cols - 1] = undefined;
    }
    this.rows = rows;
    this.cols = cols;
    this.top = 0;
    this.bottom = rows - 1;
    this.move(this.row, this.col);
  }

  keep(rows: Line[]) {
    this.history.push(...rows);
    if (this.history.length > terminalScrollbackLimit) {
      this.history.splice(0, this.history.length - terminalScrollbackLimit);
    }
  }

  move(row: number, col: number, limited = false) {
    this.row = Math.max(limited ? this.top : 0, Math.min(limited ? this.bottom : this.rows - 1, row));
    this.col = Math.max(0, Math.min(this.cols - 1, col));
    this.pendingWrap = false;
  }

  paintBlank(): Glyph | undefined {
    return this.ink.bg || this.ink.inverse ? {text:" ",ink:this.ink,width:1} : undefined;
  }

  blankLine(): Line {
    const ink = this.paintBlank();
    return ink ? Array(this.cols).fill(ink) as Line : [];
  }

  clearCell(line: Line, column: number) {
    const old = line[column];
    if (old?.width === 2) line[column + 1] = this.paintBlank();
    if (old?.width === 0 && column > 0) line[column - 1] = this.paintBlank();
    line[column] = this.paintBlank();
  }

  erase(start: number, end: number, row = this.row) {
    const line = this.lines[row];
    for (let column = start; column < end; column++) this.clearCell(line, column);
  }

  scroll(count: number, up: boolean, top = this.top, bottom = this.bottom, record = false) {
    const amount = Math.max(0, Math.min(count, bottom - top + 1));
    const lines = Array.from({ length: amount }, () => this.blankLine());
    if (up) {
      const removed = this.lines.splice(top, amount);
      this.lines.splice(bottom - amount + 1, 0, ...lines);
      if (record && top === 0 && bottom === this.rows - 1) this.keep(removed);
    } else {
      this.lines.splice(bottom - amount + 1, amount);
      this.lines.splice(top, 0, ...lines);
    }
  }

  newline(reverse = false) {
    this.pendingWrap = false;
    const edge = reverse ? this.top : this.bottom;
    if (this.row === edge) this.scroll(1, !reverse, this.top, this.bottom, !reverse);
    else this.move(this.row + (reverse ? -1 : 1), this.col);
  }

  storeCursor() { this.saved = {row:this.row,col:this.col,ink:this.ink}; }
  restoreCursor() {
    this.ink = this.saved.ink;
    this.move(this.saved.row, this.saved.col);
  }

  put(text: string) {
    const width = glyphWidth(text);
    if (!width) {
      let index = this.pendingWrap ? this.col : this.col - 1;
      const line = this.lines[this.row];
      if (line[index]?.width === 0) index--;
      const prev = line[index];
      if (prev && prev.text.length < 16) line[index] = {...prev,text:prev.text + text};
      return;
    }
    if (this.pendingWrap || (width === 2 && this.col === this.cols - 1)) {
      if (this.autoWrap) {
        this.col = 0;
        this.newline();
      } else if (width === 2) return;
    }
    const line = this.lines[this.row];
    this.clearCell(line, this.col);
    if (width === 2) this.clearCell(line, this.col + 1);
    line[this.col] = {text,ink:this.ink,width};
    if (width === 2) line[this.col + 1] = {text:"",ink:this.ink,width:0};
    if (this.col + width >= this.cols) {
      this.col = this.cols - 1;
      this.pendingWrap = this.autoWrap;
    } else this.col += width;
  }

  shiftChars(count: number, insert: boolean) {
    const line = this.lines[this.row];
    const n = Math.min(count, this.cols - this.col);
    if (!n) return;
    while (line.length < this.cols) line.push(undefined);
    if (line[this.col]?.width === 0) this.clearCell(line, this.col);
    if (insert) line.splice(this.col, 0, ...Array(n).fill(this.paintBlank()));
    else line.splice(this.col, n);
    line.length = Math.min(line.length, this.cols);
    if (line[this.cols - 1]?.width === 2) line[this.cols - 1] = undefined;
    if (!insert && line[this.col]?.width === 0) line[this.col] = undefined;
    this.pendingWrap = false;
  }
}

class TerminalScreen {
  primary: TerminalGrid;
  alternate: TerminalGrid | undefined;
  applicationCursor = false;
  bracketedPaste = false;
  lastCharacter = "";
  private parseMode: "text" | "escape" | "csi" | "ignoreCsi" | "ignoreString" | "charset" = "text";
  private sequence = "";
  private stringEscape = false;
  private pendingHighSurrogate = "";

  constructor(rows: number, cols: number) {
    this.primary = new TerminalGrid(rows, cols);
  }

  get grid() { return this.alternate ?? this.primary; }

  resize(rows: number, cols: number) {
    if (rows === this.primary.rows && cols === this.primary.cols) return;
    this.primary.size(rows, cols);
    this.alternate?.size(rows, cols);
  }

  private sgr(params: number[]) {
    const grid = this.grid;
    let ink = {...grid.ink};
    for (let i = 0; i < params.length; i++) {
      const value = params[i];
      if (value === 0) ink = {};
      if (value === 1) ink.bold = true;
      if (value === 2) ink.faint = true;
      if (value === 3) ink.italic = true;
      if (value === 4 || value === 21) ink.underline = true;
      if (value === 7) ink.inverse = true;
      if (value === 9) ink.strike = true;
      if (value === 22) { ink.bold = false; ink.faint = false; }
      if (value === 23) ink.italic = false;
      if (value === 24) ink.underline = false;
      if (value === 27) ink.inverse = false;
      if (value === 29) ink.strike = false;
      if (value === 39) ink.fg = undefined;
      if (value === 49) ink.bg = undefined;
      if (value >= 30 && value <= 37) ink.fg = ansiColor(value - 30);
      if (value >= 40 && value <= 47) ink.bg = ansiColor(value - 40);
      if (value >= 90 && value <= 97) ink.fg = ansiColor(value - 90 + 8);
      if (value >= 100 && value <= 107) ink.bg = ansiColor(value - 100 + 8);
      if (value === 38 || value === 48) {
        const channel = value === 38 ? "fg" : "bg";
        const format = params[++i];
        if (format === 5 && i + 1 < params.length) ink[channel] = ansiColor(params[++i]);
        if (format === 2 && i + 3 < params.length) {
          const rgb = params.slice(i + 1, i + 4).map(n => Math.max(0, Math.min(n, 255)));
          ink[channel] = "rgb(" + rgb.join(",") + ")";
          i += 3;
        }
      }
    }
    grid.ink = ink;
  }

  private decMode(params: number[], enabled: boolean) {
    for (const mode of params) {
      if (mode === 1) this.applicationCursor = enabled;
      if (mode === 6) {
        this.grid.originMode = enabled;
        this.grid.move(enabled ? this.grid.top : 0, 0);
      }
      if (mode === 7) this.grid.autoWrap = enabled;
      if (mode === 25) this.grid.cursorVisible = enabled;
      if (mode === 1048) {
        if (enabled) this.grid.storeCursor();
        else this.grid.restoreCursor();
      }
      if (mode === 47 || mode === 1047 || mode === 1049) {
        if (enabled && !this.alternate) {
          this.alternate = new TerminalGrid(this.primary.rows, this.primary.cols);
        } else if (!enabled) this.alternate = undefined;
      }
      if (mode === 2004) this.bracketedPaste = enabled;
    }
  }

  private control(final: string) {
    const seq = this.sequence;
    if (!/^\??[0-9;:]*$/.test(seq)) return;
    const privateMode = seq.startsWith("?");
    // Some terminals express RGB as 38:2::r:g:b.
    const numeric = privateMode ? seq.slice(1) : seq.replace(/(38|48):2::/g, "$1:2:");
    const params = numeric.split(/[;:]/).map(x => Math.min(10_000, Number(x) || 0));
    const delta = params[0] || 1;
    const grid = this.grid;
    if (privateMode) {
      if (final === "h" || final === "l") this.decMode(params, final === "h");
      return;
    }
    const cursor = (row: number, col: number) => grid.move(row, col, grid.originMode);
    const origin = grid.originMode ? grid.top : 0;
    switch (final) {
      case "A": cursor(grid.row - delta, grid.col); break;
      case "B": case "e": cursor(grid.row + delta, grid.col); break;
      case "C": case "a": cursor(grid.row, grid.col + delta); break;
      case "D": cursor(grid.row, grid.col - delta); break;
      case "E": cursor(grid.row + delta, 0); break;
      case "F": cursor(grid.row - delta, 0); break;
      case "G": case "`": cursor(grid.row, delta - 1); break;
      case "H": case "f": cursor(origin + delta - 1, (params[1] || 1) - 1); break;
      case "d": cursor(origin + delta - 1, grid.col); break;
      case "I": cursor(grid.row, (Math.floor(grid.col / 8) + delta) * 8); break;
      case "Z": cursor(grid.row, (Math.ceil(grid.col / 8) - delta) * 8); break;
      case "J":
        if (params[0] === 3) grid.history = [];
        if (params[0] === 0 || params[0] === 2) {
          for (let row = params[0] === 2 ? 0 : grid.row; row < grid.rows; row++) {
            grid.erase(params[0] === 0 && row === grid.row ? grid.col : 0, grid.cols, row);
          }
        }
        if (params[0] === 1) {
          for (let row = 0; row <= grid.row; row++) grid.erase(0, row === grid.row ? grid.col + 1 : grid.cols, row);
        }
        break;
      case "K":
        if (params[0] === 0) grid.erase(grid.col, grid.cols);
        if (params[0] === 1) grid.erase(0, grid.col + 1);
        if (params[0] === 2) grid.erase(0, grid.cols);
        break;
      case "X": grid.erase(grid.col, Math.min(grid.cols, grid.col + delta)); break;
      case "@": grid.shiftChars(delta, true); break;
      case "P": grid.shiftChars(delta, false); break;
      case "L": case "M":
        if (grid.row >= grid.top && grid.row <= grid.bottom) grid.scroll(delta, final === "M", grid.row);
        break;
      case "S": case "T": grid.scroll(delta, final === "S"); break;
      case "b":
        if (this.lastCharacter) for (let i = 0; i < Math.min(delta, grid.cols); i++) grid.put(this.lastCharacter);
        break;
      case "m": this.sgr(params); break;
      case "s": grid.storeCursor(); break;
      case "u": grid.restoreCursor(); break;
      case "r": {
        const bottom = Math.min(grid.rows, params[1] || grid.rows);
        if (delta < bottom) { grid.top = delta - 1; grid.bottom = bottom - 1; }
        grid.move(grid.originMode ? grid.top : 0, 0);
        break;
      }
    }
  }

  write(text: string) {
    let input = this.pendingHighSurrogate + text;
    this.pendingHighSurrogate = "";
    if (/[\uD800-\uDBFF]$/.test(input)) {
      this.pendingHighSurrogate = input.slice(-1);
      input = input.slice(0, -1);
    }
    for (const character of input) {
      if (this.parseMode === "ignoreString") {
        // OSC (including clipboard, hyperlinks and title), DCS, APC and PM have no browser-side effects.
        if (character === "\x07" || character === "\x9c" || (this.stringEscape && character === "\\")) {
          this.parseMode = "text";
          this.stringEscape = false;
        } else this.stringEscape = character === "\x1b";
        continue;
      }
      if (character === "\x18" || character === "\x1a") {
        this.parseMode = "text";
        continue;
      }
      if (character === "\x1b") { this.parseMode = "escape"; continue; }
      if (character === "\x9b") { this.parseMode = "csi"; this.sequence = ""; continue; }
      if (["\x90", "\x9d", "\x9e", "\x9f"].includes(character)) {
        this.parseMode = "ignoreString";
        this.stringEscape = false;
        continue;
      }
      if (this.parseMode === "escape") {
        this.parseMode = "text";
        if (character === "[") { this.parseMode = "csi"; this.sequence = ""; }
        else if ("]P_^X".includes(character)) { this.parseMode = "ignoreString"; this.stringEscape = false; }
        else if ("()*+%#".includes(character)) this.parseMode = "charset";
        else if (character === "7") this.grid.storeCursor();
        else if (character === "8") this.grid.restoreCursor();
        else if (character === "D") this.grid.newline();
        else if (character === "E") { this.grid.col = 0; this.grid.newline(); }
        else if (character === "M") this.grid.newline(true);
        else if (character === "c") {
          this.primary = new TerminalGrid(this.grid.rows, this.grid.cols);
          this.alternate = undefined;
          this.applicationCursor = false;
          this.bracketedPaste = false;
        }
        continue;
      }
      if (this.parseMode === "charset") { this.parseMode = "text"; continue; }
      if (this.parseMode === "csi" || this.parseMode === "ignoreCsi") {
        if (/^[\x40-\x7e]$/.test(character)) {
          if (this.parseMode === "csi") this.control(character);
          this.parseMode = "text";
        } else if (this.sequence.length < 128 && this.parseMode === "csi") this.sequence += character;
        else this.parseMode = "ignoreCsi";
        continue;
      }
      const grid = this.grid;
      if (character === "\r") grid.move(grid.row, 0);
      else if (character === "\n" || character === "\v" || character === "\f") grid.newline();
      else if (character === "\b") grid.move(grid.row, grid.col - 1);
      else if (character === "\t") grid.move(grid.row, (Math.floor(grid.col / 8) + 1) * 8);
      else if (!/[\x00-\x1f\x7f-\x9f\p{Cf}\p{Cs}]/u.test(character)) {
        this.lastCharacter = character;
        grid.put(character);
      }
    }
  }
}

function inkStyle(ink: Ink): CSSProperties {
  const normalInk = "var(--terminal-ink)";
  const normalPaper = "var(--terminal-paper)";
  const color = ink.inverse ? ink.bg ?? normalPaper : ink.fg ?? normalInk;
  const backgroundColor = ink.inverse ? ink.fg ?? normalInk : ink.bg;
  return {
    color, backgroundColor,
    fontWeight: ink.bold ? 700 : undefined, fontStyle: ink.italic ? "italic" : undefined,
    opacity: ink.faint ? 0.72 : undefined,
    textDecoration: [ink.underline && "underline", ink.strike && "line-through"].filter(Boolean).join(" ") || undefined,
  };
}

function TerminalLine({ cells, caret }: { cells:Line; caret?:number }) {
  const runs: Array<{text:string;ink:Ink;pointer:boolean}> = [];
  const normal: Ink = {};
  const end = Math.max(cells.length, (caret ?? -1) + 1);
  for (let i = 0; i < end; i++) {
    const cell = cells[i];
    if (cell?.width === 0) continue;
    const ink = cell?.ink ?? normal;
    const pointer = i === caret || (cell?.width === 2 && i + 1 === caret);
    const current = runs.at(-1);
    if (current && current.ink === ink && !pointer && !current.pointer) current.text += cell?.text ?? " ";
    else runs.push({ text:cell?.text ?? " ", ink, pointer });
  }
  return <div className={css.terminalLine}>{runs.map((run,index) =>
    <span key={index} className={run.pointer ? css.terminalCaret : undefined} style={inkStyle(run.ink)}>{run.text}</span>
  )}</div>;
}

function terminalKey(event: ReactKeyboardEvent<HTMLTextAreaElement>, applicationCursor: boolean) {
  if (event.nativeEvent.isComposing || event.metaKey) return undefined;
  const { key, ctrlKey, altKey, shiftKey } = event;
  if (ctrlKey && shiftKey && /^(c|v)$/i.test(key)) return undefined;
  if (ctrlKey && /^v$/i.test(key)) return undefined;
  if (ctrlKey && /^c$/i.test(key) && window.getSelection()?.toString()) return undefined;
  const modifiers = 1 + Number(shiftKey) + Number(altKey) * 2 + Number(ctrlKey) * 4;
  const directions: Record<string,string> = {ArrowUp:"A",ArrowDown:"B",ArrowRight:"C",ArrowLeft:"D",Home:"H",End:"F"};
  if (directions[key]) {
    return "\x1b" + (modifiers > 1 ? "[1;" + modifiers : applicationCursor ? "O" : "[") + directions[key];
  }
  if (key === "Enter") return altKey ? "\x1b\r" : "\r";
  if (key === "Backspace") return altKey ? "\x1b\x7f" : "\x7f";
  if (key === "Escape") return "\x1b";
  if (key === "Tab" && shiftKey) return "\x1b[Z";
  // Leave plain Tab to keyboard navigation. The toolbar sends the guest Tab character.
  const tildeKeys: Record<string,number> = {Insert:2,Delete:3,PageUp:5,PageDown:6,F5:15,F6:17,F7:18,F8:19,F9:20,F10:21,F11:23,F12:24};
  if (tildeKeys[key]) return "\x1b[" + tildeKeys[key] + (modifiers > 1 ? ";" + modifiers : "") + "~";
  if (/^F[1-4]$/.test(key)) return "\x1bO" + "PQRS"[Number(key[1])-1];
  if (ctrlKey && /^[A-Z]$/i.test(key)) return (altKey ? "\x1b" : "") + String.fromCharCode(key.toUpperCase().charCodeAt(0) - 64);
  if (ctrlKey && /^[ @\[\]\\^_]$/.test(key)) return String.fromCharCode(key === " " ? 0 : key.charCodeAt(0) & 31);
  return undefined;
}

type TerminalPanelProps = {
  view: View;
  readOnly?: boolean;
  blocked: boolean;
  act: GuestWorkProps["act"];
  exchange: (request: TerminalRequest) => Promise<TerminalReply>;
};

function TerminalPanel({ view, readOnly, blocked, act, exchange }: TerminalPanelProps) {
  const terminal = view.terminal;
  const [state, setState] = useState<"running" | "exited">("running");
  const [exitCode, setExitCode] = useState<number>();
  const [failure, setFailure] = useState("");
  const [, redraw] = useState(0);
  const [keyboard, setKeyboard] = useState(false);
  const input = useRef<HTMLTextAreaElement>(null);
  const frame = useRef<HTMLDivElement>(null);
  const metrics = useRef<HTMLSpanElement>(null);
  const cursor = useRef(0);
  const queued = useRef("");
  const [initialScreen] = useState(() => new TerminalScreen(terminalDefault.rows, terminalDefault.cols));
  const screen = useRef(initialScreen);
  const host = useRef<HTMLDivElement>(null);
  const wake = useRef<() => void>(() => {});
  const following = useRef(true);
  const composing = useRef(false);
  const config = useRef({ exchange, blocked, readOnly });
  useEffect(() => {
    config.current = { exchange, blocked, readOnly };
    if (blocked || readOnly) queued.current = "";
  });

  useEffect(() => {
    const container = frame.current, character = metrics.current;
    if (!container || !character || typeof ResizeObserver === "undefined") return;
    const resize = () => {
      const size = character.getBoundingClientRect();
      if (!size.width || !size.height) return;
      const cols = Math.max(24, Math.min(200, Math.floor((container.clientWidth - 24) / size.width)));
      const rows = Math.max(8, Math.min(80, Math.floor((container.clientHeight - 20) / size.height)));
      screen.current.resize(rows, cols);
      redraw(n => n + 1);
    };
    const observer = new ResizeObserver(resize);
    observer.observe(container);
    resize();
    return () => observer.disconnect();
  }, [terminal?.id]);

  useEffect(() => {
    if (!terminal || !host.current) return;
    let stopped = false;
    let visible = typeof IntersectionObserver === "undefined";
    let inFlight = false;
    let ended = false;
    let failures = 0;
    let timer: number | undefined;
    const active = () => visible && document.visibilityState === "visible" && document.hasFocus();

    function schedule(after: number) {
      window.clearTimeout(timer);
      if (!stopped && !ended && !inFlight && active()) timer = window.setTimeout(tick, after);
    }

    async function tick() {
      if (stopped || ended || inFlight || !active()) return;
      if (config.current.blocked) {
        // An owner review has paused input and may be finalizing this terminal.
        schedule(400);
        return;
      }
      inFlight = true;
      let count = Math.min(queued.current.length, terminalInputLimit);
      if (/[\uD800-\uDBFF]/.test(queued.current[count - 1] ?? "")) count--;
      const keys = config.current.readOnly ? "" : queued.current.slice(0, count);
      queued.current = queued.current.slice(count);
      const { rows, cols } = screen.current.grid;
      let moving = false;
      try {
        const reply = await config.current.exchange({ id:terminal!.id,input:keys,cursor:cursor.current,rows,cols });
        if (stopped) return;
        cursor.current = reply.cursor;
        if (reply.reset) screen.current = new TerminalScreen(rows, cols);
        screen.current.write(reply.output);
        moving = Boolean(reply.output);
        setFailure("");
        if (reply.state === "exited") {
          ended = true;
          queued.current = "";
          setExitCode(reply.exitCode);
          setState("exited");
        }
        if (moving || reply.reset || ended) redraw(n => n + 1);
        failures = 0;
      } catch {
        if (!stopped) {
          failures = Math.min(failures + 1, 4);
          if (keys) {
            queued.current = "";
            setFailure("Connection interrupted. Check what reached the guest before sending input again.");
          } else setFailure("Terminal connection interrupted. Waiting to reconnect.");
        }
      } finally {
        inFlight = false;
        schedule(failures ? Math.min(12_000, 750 * (2 ** failures)) : queued.current ? 0 : moving ? 220 : 900);
      }
    }

    const resume = () => schedule(failures ? 750 : 0);
    wake.current = resume;
    const observer = typeof IntersectionObserver === "undefined" ? undefined
      : new IntersectionObserver(entries => { visible = entries.some(entry => entry.isIntersecting); resume(); });
    observer?.observe(host.current);
    document.addEventListener("visibilitychange", resume);
    window.addEventListener("focus", resume);
    window.addEventListener("blur", resume);
    resume();
    return () => {
      stopped = true;
      queued.current = "";
      wake.current = () => {};
      window.clearTimeout(timer);
      observer?.disconnect();
      document.removeEventListener("visibilitychange", resume);
      window.removeEventListener("focus", resume);
      window.removeEventListener("blur", resume);
    };
  }, [terminal?.id]);

  useEffect(() => {
    const element = frame.current;
    if (element && (following.current || screen.current.alternate)) element.scrollTop = element.scrollHeight;
  });

  function send(keys: string) {
    if (!terminal || readOnly || blocked || state === "exited" || !keys) return;
    if (queued.current.length + keys.length > terminalQueueLimit) {
      setFailure("Input is too large. Send smaller pieces after the terminal catches up.");
      return;
    }
    queued.current += keys;
    wake.current();
  }

  const active = terminal?.state !== "exited" && state !== "exited";
  const writable = active && !readOnly && !blocked;
  const grid = screen.current.grid;
  const history = screen.current.alternate ? [] : grid.history;
  let mode = terminal?.kind === "opencode" ? "OpenCode" : "Shell";
  if (!terminal) mode = "Interactive terminal";

  return <section className={css.section} aria-label="Guest terminal">
    <div className={css.sectionBar}>
      <h3>{mode}</h3>
      {terminal && <span className={css.status}>
        {active ? "Connected" : exitCode === undefined ? "Exited" : "Exited · " + exitCode}
      </span>}
    </div>
    {!terminal && !readOnly && (view.available.includes("terminal") ? <>
      <p>Open a shell or OpenCode on a separate project copy inside Ubuntu. Review the launch and its network settings first.</p>
      <div className={css.actions}>
        <button type="button" className={css.primary} disabled={blocked} onClick={() => void act("terminal", "shell")}>Review shell launch</button>
        <button type="button" disabled={blocked} onClick={() => void act("terminal", "opencode")}>Review OpenCode launch</button>
      </div>
    </> : <p>{view.state !== "Running" ? "Start the Ubuntu VM to use a terminal."
      : !view.session ? "Approve a Roam session before opening a shell or OpenCode."
        : view.conversation ? "End the current Pi conversation before opening a terminal."
          : view.candidate ? "Review or discard the current guest changes before opening a terminal."
            : "Resolve the pending owner request before opening a terminal."}</p>)}
    {terminal && <div ref={host}>
      <p>{terminal.network ? "Network · " + terminal.network + " · " : ""}The terminal works on a guest copy. Finish to review changes or discard the copy.</p>
      <div className={css.terminalWrapper} data-keyboard={keyboard}>
        <div ref={frame} className={css.terminalFrame} tabIndex={0} aria-label="Terminal screen"
          onScroll={event => {
            const element = event.currentTarget;
            following.current = element.scrollHeight - element.scrollTop - element.clientHeight < 28;
          }}>
          <span ref={metrics} className={css.terminalMeasure} aria-hidden="true">M</span>
          {history.map((line,index) => <TerminalLine key={"history-"+index} cells={line} />)}
          {grid.lines.map((line,index) => <TerminalLine key={"screen-"+index} cells={line}
            caret={active && grid.cursorVisible && index === grid.row ? grid.col : undefined} />)}
        </div>
        {writable && <textarea ref={input} className={css.terminalInput} aria-label="Terminal keyboard input"
          autoCapitalize="none" autoCorrect="off" spellCheck={false} rows={1}
          onFocus={() => setKeyboard(true)} onBlur={() => setKeyboard(false)}
          onKeyDown={event => {
            const data = terminalKey(event, screen.current.applicationCursor);
            if (data !== undefined) { event.preventDefault(); send(data); }
          }}
          onPaste={event => {
            event.preventDefault();
            const text = event.clipboardData.getData("text/plain");
            if (!text) return;
            const clean = text.replace(/\r\n?/g, "\n").replace(/[\x00-\x08\x0b-\x1f\x7f-\x9f]/g, "");
            send(screen.current.bracketedPaste ? "\x1b[200~" + clean + "\x1b[201~" : clean.replace(/\n/g, "\r"));
          }}
          onCompositionStart={() => { composing.current = true; }}
          onCompositionEnd={event => {
            composing.current = false;
            send(event.currentTarget.value);
            event.currentTarget.value = "";
          }}
          onChange={event => {
            if (!composing.current) {
              send(event.currentTarget.value);
              event.currentTarget.value = "";
            }
          }} />}
      </div>
      {failure && <p role="status" className={css.alert}>{failure}</p>}
      <div className={css.actions}>
        {writable && <>
          <button type="button" onClick={() => input.current?.focus()}>Focus terminal input</button>
          <button type="button" onClick={() => { send("\t"); input.current?.focus(); }}>Send Tab</button>
          <button type="button" onClick={() => send("\x03")}>Interrupt</button>
        </>}
        {!readOnly && view.available.includes("finish-terminal") && <button type="button" disabled={blocked}
          className={css.primary} onClick={() => void act("finish-terminal")}>Finish and review changes</button>}
        {!readOnly && view.available.includes("discard-terminal") && <button type="button" disabled={blocked}
          onClick={() => void act("discard-terminal")}>{labels["discard-terminal"]}</button>}
      </div>
    </div>}
  </section>;
}
