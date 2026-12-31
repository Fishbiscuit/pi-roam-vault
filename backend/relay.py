"""Per-task guest capability scoped to a locally enrolled OpenAI Responses relay."""

from contextlib import contextmanager
from dataclasses import dataclass, field, replace
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import select
import shlex
import socket
import stat
import subprocess
import sys
import threading
import time
import types


LOOPBACK = "127.0.0.1"
PROXY_PIN = "0c80c4bfbdfd8d125d8e6fea055cb261374afe1098acfb8d0337049b05e2690a"
ACTIVITY_PIN = "f12d820a3615fa305e4c7ae5a10f67f0aaae429066cd9b0d7e7bb952b2052fca"
EVENT_LIMIT = 128
DENIAL_LABELS = frozenset({
    "route_not_allowed", "unauthorized", "unknown_provider", "proxy_busy",
    "too_many_connections", "body_too_large", "incomplete_body", "invalid_chunk",
    "invalid_trailers", "invalid_transfer_encoding", "invalid_content_length", "invalid_url",
})
VM_NAME = re.compile(r"roam-[a-f0-9]{14}")
BOOT_ID = re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}")
SSH_USER = re.compile(r"[A-Za-z_][A-Za-z0-9_-]{0,63}")
SSH_READY = b"roam-ai-vault-relay-ready\n"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def file_identity(info):
    return (info.st_dev, info.st_ino, info.st_uid, info.st_mode, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def ordinary_file(path, *, private=True):
    require(path.is_absolute() and path.resolve() == path, "Relay file must be canonical")
    info = path.lstat()
    mode_mask = 0o077 if private else 0o022
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
            and info.st_nlink == 1 and not info.st_mode & mode_mask,
            "Relay file owner, permissions or links are unsafe")
    return info


def read_file(path, limit, *, private=True):
    before = ordinary_file(path, private=private)
    require(0 < before.st_size <= limit, "Relay input exceeds its limit")
    handle = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(handle, "rb") as stream:
        require(file_identity(os.fstat(handle)) == file_identity(before), "Relay input changed")
        value = stream.read(limit + 1)
        require(len(value) == before.st_size and file_identity(before) == file_identity(os.fstat(handle))
                == file_identity(path.lstat()), "Relay input changed")
    return value


def unique_object(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "Duplicate relay metadata keys")
    return result


@dataclass(frozen=True)
class Lease:
    port: int
    token: str = field(repr=False)
    model: str
    expiry: int


def read_lease(v):
    """Read the current owner-only bearer and enforce model and lease bounds."""
    root = Path(v.root)
    require(root.is_absolute() and root.resolve() == root, "Relay directory must be canonical")
    info = root.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o077,
            "Relay directory must be private")
    data = json.loads(read_file(root / "relay.json", 2048), object_pairs_hook=unique_object)
    require(type(data) is dict and set(data) == {"port", "token", "model", "expiry"},
            "Relay metadata fields differ")
    require(type(data["port"]) is int and 1024 <= data["port"] <= 65535,
            "Expected an unprivileged loopback relay port")
    require(type(data["token"]) is str and re.fullmatch(r"[a-f0-9]{64}", data["token"]),
            "Invalid relay authentication")
    require(v.project.get("provider") == "openai" and type(data["model"]) is str
            and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,119}", data["model"])
            and data["model"] == v.project.get("model"), "Relay model differs from enrolled model")
    now = time.time()
    require(type(data["expiry"]) is int and now < data["expiry"] <= now + 3600,
            "Relay lease is expired or exceeds one hour")
    return Lease(**data)


def lease_fingerprint(lease):
    return hashlib.sha256(json.dumps([lease.port, lease.model, lease.expiry, lease.token]).encode()).hexdigest()


def load_pinned(v, relative_path, pin):
    path = Path(v.src) / relative_path
    source = read_file(path, 262144, private=False)
    require(v.c["pins"][relative_path] == hashlib.sha256(source).hexdigest() == pin,
            "Upstream Vault source does not match its shipped pin")
    name = "_roam_vault_upstream_" + secrets.token_hex(8)
    module = types.ModuleType(name)
    module.__file__ = str(path)
    # Dataclasses consult sys.modules during definition. Execute the exact bytes already verified.
    sys.modules[name] = module
    try:
        exec(compile(source, str(path), "exec"), module.__dict__)
    finally:
        del sys.modules[name]
    return module


class ResponseTiming:
    """Observe only final HTTP status and elapsed time in the upstream proxy."""

    def __init__(self, activity):
        self.activity = activity
        self.started = time.monotonic()
        self.recorded = False

    def response(self, status, _headers):
        if self.recorded:
            return
        self.recorded = True
        if type(status) is not int or not 100 <= status <= 599:
            status = 502
        milliseconds = min(86_400_000, max(0, int((time.monotonic() - self.started) * 1000)))
        self.activity.observe("model", provider="openai", status=status, ms=milliseconds)

    def feed(self, _body_chunk):
        pass

    def finish(self):
        self.response(502, None)


class RelayActivity:
    """Adapt the upstream Recorder without invoking its request or response parser."""

    def __init__(self, module, path):
        self.module = module
        self.path = path
        self.recorder = module.Recorder(path)
        self.lock = threading.Lock()
        self.closed = False
        self.counts = {"model": 0, "blocked": 0}

    def ready(self):
        self.recorder.ready(["openai"])

    def blocked(self, reason, _method="", _path=""):
        label = reason if isinstance(reason, str) and reason in DENIAL_LABELS else "request_refused"
        self.observe("blocked", reason=label)

    def exchange(self, _provider, _headers, _body):
        return ResponseTiming(self)

    def observe(self, kind, **fields):
        with self.lock:
            if self.closed:
                return
            self.counts[kind] += 1
            if self.counts[kind] <= EVENT_LIMIT:
                self.recorder.event(kind, **fields)

    def end(self, status):
        with self.lock:
            self.closed = True
            for kind, count in self.counts.items():
                if count > EVENT_LIMIT:
                    self.module.append(self.path, "limit", what=kind, max=EVENT_LIMIT,
                                       missing=count - EVENT_LIMIT)
            self.recorder.close()
            self.module.append(self.path, "end", status=status,
                               requests=self.counts["model"], blocked=self.counts["blocked"])


@contextmanager
def record_activity(v):
    module = load_pinned(v, "bin/ai_vault_activity.py", ACTIVITY_PIN)
    volume = Path(v.vol)
    require(VM_NAME.fullmatch(v.vm) and volume.is_absolute() and volume.resolve() == volume
            and volume.is_dir(), "Invalid relay activity volume")
    folder = volume / "activity"
    try:
        folder.mkdir(mode=0o700)
    except FileExistsError:
        pass
    info = folder.lstat()
    require(folder.resolve() == folder and stat.S_ISDIR(info.st_mode)
            and info.st_uid == os.getuid() and not info.st_mode & 0o077,
            "Unsafe Vault activity directory")
    session = time.strftime("%Y%m%d-%H%M%S-") + secrets.token_hex(3)
    log = folder / (session + ".jsonl")
    os.close(os.open(log, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600))
    activity = RelayActivity(module, log)
    module.append(log, "start", id=session, where="vault", vm=v.vm, os="linux", mode="relay", proxy=True)
    status = 1
    try:
        yield activity
        status = 0
    finally:
        activity.end(status)


@contextmanager
def scoped_proxy(module, *args, name, handler=None, check_tls=None, **kwargs):
    clients = set()
    lock = threading.Lock()

    class ScopedServer(module.ProxyServer):
        def process_request(self, request, client_address):
            with lock:
                clients.add(request)
            return super().process_request(request, client_address)

        def shutdown_request(self, request):
            try:
                super().shutdown_request(request)
            finally:
                with lock:
                    clients.discard(request)

    with ScopedServer(*args, **kwargs) as server:
        if handler is not None:
            server.RequestHandlerClass = handler
        if check_tls is not None:
            check_tls(server.ssl_context)
        worker = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1},
                                  daemon=True, name=name)
        worker.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            worker.join()
            with lock:
                active = tuple(clients)
            for request in active:
                try:
                    request.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass


@contextmanager
def host_proxy(v, lease, capability, activity):
    module = load_pinned(v, "bin/ai-proxy", PROXY_PIN)
    spec = replace(module.PROVIDERS["openai"], allowed_routes=(("POST", re.compile(r"/v1/responses")),))
    with scoped_proxy(
        module, (LOOPBACK, 0), capability, {"openai": spec}, {"openai": lease.token},
        {"openai": (LOOPBACK, lease.port, False)}, [], activity=activity, name="roam-vault-relay",
    ) as port:
        yield port


def ssh_argv(v, port):
    lima = Path(v.lima)
    require(VM_NAME.fullmatch(v.vm) and lima.is_absolute() and lima.resolve() == lima,
            "Selected Lima machine path is invalid")
    require(type(port) is int and 1024 <= port <= 65535, "Invalid reverse forward port")
    fields = {}
    consumed = {"hostname", "port", "user", "identityfile", "userknownhostsfile", "hostkeyalias"}
    config = lima / v.vm / "ssh.config"
    for line in read_file(config, 16384).decode("utf-8").splitlines():
        words = shlex.split(line, comments=True)
        if not words or words[0].lower() not in consumed:
            continue
        key = words[0].lower()
        require(len(words) == 2 and key not in fields, "Invalid Lima SSH endpoint")
        fields[key] = words[1]
    alias = "lima-" + v.vm
    user = fields.get("user", "")
    ssh_port = fields.get("port", "")
    require(fields.get("hostname") == LOOPBACK and SSH_USER.fullmatch(user)
            and fields.get("hostkeyalias") == alias and re.fullmatch(r"[0-9]{1,5}", ssh_port)
            and 1024 <= int(ssh_port) <= 65535, "Invalid Lima SSH endpoint")
    key = lima / "_config" / "user"
    known = lima / v.vm / "ssh.known_hosts"
    require(fields.get("identityfile") == str(key) and fields.get("userknownhostsfile") == str(known),
            "Lima SSH identity differs from the selected VM")
    for path in (key, known):
        require(all(char.isprintable() and char not in '"\\%$' for char in str(path)),
                "Unsupported character in Lima SSH file path")
        ordinary_file(path)
    # Never read the generated config as executable SSH configuration.
    # A fixed cat command acknowledges forwarding and ties it to a supervisory stdin pipe.
    return [
        "/usr/bin/ssh", "-F", "/dev/null", "-T", "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=6", "-o", "ConnectionAttempts=1", "-o", "ExitOnForwardFailure=yes",
        "-o", "StrictHostKeyChecking=yes", "-o", "GlobalKnownHostsFile=/dev/null",
        "-o", f'UserKnownHostsFile="{known}"', "-o", f"HostKeyAlias={alias}",
        "-o", "IdentityAgent=none", "-o", "IdentitiesOnly=yes", "-o", "PreferredAuthentications=publickey",
        "-o", "ForwardAgent=no", "-o", "ForwardX11=no", "-o", "PermitLocalCommand=no",
        "-o", "ProxyCommand=none", "-o", "ProxyJump=none", "-o", "ControlMaster=no",
        "-o", "ControlPath=none", "-o", "ControlPersist=no", "-o", "UpdateHostKeys=no",
        "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=2",
        "-i", str(key), "-l", user, "-p", ssh_port,
        "-R", f"{LOOPBACK}:{port}:{LOOPBACK}:{port}", "--", LOOPBACK, "/bin/cat",
    ]


def wait_ready(process, timeout=10):
    process.stdin.write(SSH_READY)
    process.stdin.flush()
    fd = process.stdout.fileno()
    deadline = time.monotonic() + timeout
    response = bytearray()
    while len(response) < len(SSH_READY):
        remaining = deadline - time.monotonic()
        require(remaining > 0 and select.select([fd], [], [], remaining)[0],
                "Temporary Lima relay did not become ready")
        part = os.read(fd, len(SSH_READY) - len(response))
        require(part, "Temporary Lima relay closed before acknowledgement")
        response.extend(part)
    require(response == SSH_READY and process.poll() is None, "Temporary Lima relay acknowledgement differed")


@contextmanager
def reverse_tunnel(v, port):
    command = ssh_argv(v, port)
    with subprocess.Popen(
        command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        cwd=v.root, env={"PATH": "/usr/bin:/bin", "HOME": "/", "LANG": "C"}, close_fds=True,
    ) as process:
        try:
            wait_ready(process)
            yield
        finally:
            if process.poll() is None:
                process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)


@contextmanager
def open_relay(v, boot, approved=None):
    """Return only per-task guest credentials, never the owner's relay bearer."""
    require(type(boot) is str and BOOT_ID.fullmatch(boot), "Malformed relay VM identity")
    lease = read_lease(v)
    if approved is not None:
        require(lease_fingerprint(lease) == approved, "Relay lease changed after review")
    require(v.status()["state"] == "Running" and v.witness() == boot, "Relay VM or boot changed")
    capability = "ai_cap_" + secrets.token_hex(24)
    with record_activity(v) as activity:
        with host_proxy(v, lease, capability, activity) as port, reverse_tunnel(v, port):
            require(v.status()["state"] == "Running" and v.witness() == boot, "Relay VM or boot changed")
            require(read_lease(v) == lease, "Relay lease changed before execution")
            activity.ready()
            # The caller passes this mapping through private guest stdin only.
            yield {"OPENAI_BASE_URL": f"http://{LOOPBACK}:{port}/openai/v1",
                   "OPENAI_API_KEY": capability}
