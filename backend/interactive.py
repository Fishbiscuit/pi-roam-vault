"""One owner-approved Linux PTY per Vault machine, bridged through a private socket."""

from __future__ import annotations

import base64
import codecs
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import select
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time


HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from engine import Engine  # noqa: E402
from relay import BOOT_ID, VM_NAME, lease_fingerprint, open_relay, read_lease, ssh_argv  # noqa: E402


SESSION_ID = re.compile(r"[a-f0-9]{32}")
ACCESS_KEY = re.compile(r"[a-f0-9]{64}")
SOCKET_DIR = re.compile(r"rvt-[a-z0-9_]{8}")
SESSION_SECONDS = 900
IDLE_SECONDS = 120
READY_SECONDS = 18
FINISH_SECONDS = 12
RING_CHARS = 524288
READ_CHARS = 131072
MAX_INPUT_UNITS = 2048
MAX_SOCKET_REQUEST = 24 * 1024
MAX_SOCKET_RESPONSE = 2 * 1024 * 1024
MAX_GUEST_PACKET = 32 * 1024 * 1024
MAX_OWNER_OUTPUT = 2 * 1024 * 1024
ROOT_TEMP = Path("/tmp").resolve()
SAFE_ENV = {"PATH": "/usr/bin:/bin", "HOME": "/", "LANG": "C"}


def require(condition, message="Terminal request refused"):
    if not condition:
        raise ValueError(message)


def packet(data):
    return json.dumps(data, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("ascii") + b"\n"


def decode(data):
    def unique(pairs):
        fields = dict(pairs)
        require(len(fields) == len(pairs))
        return fields
    value = json.loads(data, object_pairs_hook=unique)
    require(type(value) is dict)
    return value


def authorized_state(v, boot):
    require(type(boot) is str and BOOT_ID.fullmatch(boot) and VM_NAME.fullmatch(v.vm))
    require(v.status()["state"] == "Running" and v.witness() == boot, "Selected guest is stopped or restarted")
    state = v.state()
    require(type(state.get("files")) is dict, "Missing checked guest manifest")
    return state


def native_selected(v, kind):
    return kind == "opencode" and not v.relay and getattr(v, "providers", False)


def launch_plan(v, boot, kind):
    require(kind in ("shell", "opencode"))
    state = authorized_state(v, boot)
    lease = read_lease(v) if kind == "opencode" and v.relay else None
    fingerprint = lease_fingerprint(lease) if lease else None
    if native_selected(v, kind):
        from native_provider import native_plan, native_fingerprint
        lease = native_plan(v)
        fingerprint = native_fingerprint(lease)
    selection = {
        "format": 1, "boot": boot, "vm": v.vm, "kind": kind,
        "config": v.c, "files": state["files"],
        "lease": fingerprint,
    }
    key = hashlib.sha256(packet(selection)).hexdigest()
    return key, state["files"], lease


def plan(v, boot, kind):
    key, _, lease = launch_plan(v, boot, kind)
    label = "OpenCode" if kind == "opencode" else "a Linux shell"
    transport = (
        "Guest networking will be enabled. OpenCode may send project or prompt data to the enrolled relay "
        "and incur model charges. Any process in the guest job can make network requests."
        if lease else "Guest networking is disabled. External model calls are unavailable."
    )
    network = "OpenAI relay + guest network" if lease else "loopback only"
    if native_selected(v, kind):
        network = lease.provider + " via AI Vault + guest network"
        transport = ("Use " + lease.provider + " / " + lease.model + " via the host's AI Vault Keychain proxy. "
                     "Guest networking will be enabled. Project data and prompts can leave the VM and incur model charges. "
                     "Other processes in this guest job can also use the temporary access.")
    return {"key": key, "network": network, "body": (
        f"Start {label} in a temporary copy of this Linux project's /workspace. "
        "Approve the owner terminal input and output for up to 15 minutes. "
        "Exit to review the changes. A separate adoption is required before the Vault project changes.\n\n" + transport
    )}


def local_directory(path):
    require(path.is_absolute() and path.resolve(strict=True) == path)
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700)
    return path


def registry(v):
    local_directory(Path(v.root))
    parent = Path(v.root) / "terminals"
    try:
        parent.mkdir(mode=0o700)
    except FileExistsError:
        pass
    local_directory(parent)
    require(VM_NAME.fullmatch(v.vm))
    return parent / (v.vm + ".json")


def read_info(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1
                and stat.S_IMODE(info.st_mode) == 0o600 and 0 < info.st_size <= 2048)
        value = stream.read(2049)
        require(len(value) == info.st_size)
    row = decode(value)
    require(set(row) == {"id", "boot", "key", "root", "expires"}
            and type(row["id"]) is str and SESSION_ID.fullmatch(row["id"])
            and type(row["boot"]) is str and BOOT_ID.fullmatch(row["boot"])
            and type(row["key"]) is str and ACCESS_KEY.fullmatch(row["key"])
            and type(row["root"]) is str and SOCKET_DIR.fullmatch(row["root"])
            and type(row["expires"]) is int)
    return row


def forget_info(path, row):
    try:
        if read_info(path) == row:
            path.unlink()
    except FileNotFoundError:
        pass


def socket_rpc(row, request, timeout=5):
    endpoint = local_directory(ROOT_TEMP / row["root"]) / "sock"
    info = endpoint.lstat()
    require(stat.S_ISSOCK(info.st_mode) and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o600)
    request = {"id": row["id"], "auth": row["key"], **request}
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(timeout)
        client.connect(str(endpoint))
        out = packet(request)
        require(len(out) <= MAX_SOCKET_REQUEST)
        client.sendall(out)
        with client.makefile("rb") as stream:
            data = stream.readline(MAX_SOCKET_RESPONSE + 1)
    require(0 < len(data) <= MAX_SOCKET_RESPONSE and data.endswith(b"\n"), "Terminal helper reply is missing")
    response = decode(data)
    require(response.get("ok") is True, response.get("error", "Terminal helper rejected the operation"))
    return response["result"]


def registered(v, boot, ident):
    require(type(ident) is str and SESSION_ID.fullmatch(ident))
    path = registry(v)
    row = read_info(path)
    require(row["id"] == ident and row["boot"] == boot, "Terminal grant does not match")
    return path, row


def terminal_expiry(until_ms, now):
    require(type(until_ms) is int and now < until_ms // 1000 <= now + 1800, "Owner grant expired")
    return min(until_ms // 1000, now + SESSION_SECONDS)


def start(v, boot, ident, kind, key, until_ms):
    require(type(ident) is str and SESSION_ID.fullmatch(ident))
    expected_key, _, _ = launch_plan(v, boot, kind)
    require(key == expected_key, "Terminal plan changed after approval")
    path = registry(v)
    try:
        prior = read_info(path)
    except FileNotFoundError:
        prior = None
    if prior is not None:
        require(prior["expires"] < int(time.time()) and not (ROOT_TEMP / prior["root"]).exists(),
                "This guest already has a terminal")
        forget_info(path, prior)
    expires = terminal_expiry(until_ms, int(time.time()))
    root = Path(tempfile.mkdtemp(prefix="rvt-", dir=ROOT_TEMP))
    row = {"id": ident, "boot": boot, "key": secrets.token_hex(32),
           "root": root.name, "expires": expires}
    process = None
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, "wb") as output:
            output.write(packet(row))
        process = subprocess.Popen([sys.executable, "-I", "-B", str(Path(__file__).resolve()), "serve"],
                                   stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                   cwd=v.root, env=SAFE_ENV, start_new_session=True, close_fds=True)
        process.stdin.write(packet({"root": str(v.root), "alias": v.alias, "row": row,
                                    "kind": kind, "plan": key}))
        process.stdin.close()
        deadline = time.monotonic() + READY_SECONDS + 5
        while time.monotonic() < deadline:
            require(process.poll() is None, "Guest terminal could not start")
            try:
                ack = socket_rpc(row, {"op": "ping"}, timeout=0.7)
                if ack.get("state")=="exited":break
                if ack.get("state") == "running":
                    return {"id": ident}
            except (ValueError, OSError):
                pass
            time.sleep(0.05)
        raise ValueError("Guest terminal did not become ready")
    except BaseException:
        if process is not None:
            terminate(process)
        forget_info(path, row)
        if root.is_dir() and not root.is_symlink() and local_directory(root) == root:
            shutil.rmtree(root)
        raise


def terminal_request(q):
    text, cursor, rows, cols = (q.get(key) for key in ("input", "cursor", "rows", "cols"))
    require(type(text) is str and len(text.encode("utf-16-le")) <= 2 * MAX_INPUT_UNITS)
    require(type(cursor) is int and 0 <= cursor <= MAX_OWNER_OUTPUT)
    require(type(rows) is int and 2 <= rows <= 80 and type(cols) is int and 2 <= cols <= 200)
    return {"input": text, "cursor": cursor, "rows": rows, "cols": cols}


def io(v, boot, q):
    request = terminal_request(q)
    _, row = registered(v, boot, q.get("id"))
    authorized_state(v, boot)
    require(time.time() < row["expires"], "Terminal grant expired")
    result = socket_rpc(row, {"op": "io", **request})
    require(result.get("id") == q["id"])
    return result


def finish(v, boot, ident, discard):
    require(type(discard) is bool)
    path, row = registered(v, boot, ident)
    state = None if discard else authorized_state(v, boot)
    try:
        result = socket_rpc(row, {"op": "discard" if discard else "finish"}, timeout=FINISH_SECONDS + 3)
    except (FileNotFoundError, ConnectionRefusedError):
        if not discard:
            raise
        forget_info(path, row)
        return {}
    if discard:
        forget_info(path, row)
        return {}
    require(type(result.get("code")) is int and result.get("hashes") == state["files"]
            and authorized_state(v, boot)["files"] == state["files"], "Terminal workspace changed")
    forget_info(path, row)
    return result


class ScreenFilter:
    """Keep ordinary terminal rendering; drop clipboard, links, queries and side channels."""

    CSI_FINALS = frozenset("@ABCDEFGHJKLMPSTXZ`abcdefghlmpqrsu`~")
    SIMPLE_ESCAPES = frozenset("78=><DEMHc")
    ALLOWED_PRIVATE_MODES = {1, 6, 7, 12, 25, 47, 1000, 1002, 1003, 1004, 1006, 1047, 1048, 1049, 2004}

    def __init__(self, secrets_to_remove=()):
        self.decode = codecs.getincrementaldecoder("utf-8")("replace")
        self.state = "text"
        self.params = ""
        self.pending = ""
        self.secrets = tuple(sorted((item for item in secrets_to_remove if item), key=len, reverse=True))

    def hide_secrets(self, text, final=False):
        text = self.pending + text
        safe = []
        at = 0
        while at < len(text):
            match = next((item for item in self.secrets if text.startswith(item, at)), None)
            if match:
                safe.append("[filtered]")
                at += len(match)
            elif not final and text[at] in {item[0] for item in self.secrets} and any(
                    item.startswith(text[at:]) for item in self.secrets):
                break
            else:
                safe.append(text[at])
                at += 1
        self.pending = text[at:]
        return "".join(safe)

    def valid_csi(self, final):
        if final not in self.CSI_FINALS or not re.fullmatch(r"[0-9;:?>=< ]{0,80}", self.params):
            return False
        if final in "hl" and self.params.startswith("?"):
            try:
                modes = {int(mode) for mode in self.params[1:].split(";")}
                return bool(modes) and modes <= self.ALLOWED_PRIVATE_MODES
            except ValueError:
                return False
        return final != "t"

    def feed(self, data, final=False):
        shown = []
        for char in self.decode.decode(data, final=final):
            if self.state == "text":
                if char == "\x1b":
                    self.state = "esc"
                elif char in "\b\t\r\n" or char.isprintable():
                    shown.append(char)
            elif self.state == "esc":
                if char == "[":
                    self.params = ""
                    self.state = "csi"
                elif char in "]P_^X":
                    self.state = "opaque"
                elif char in "()*+%#":
                    self.state = "charset"
                else:
                    if char in self.SIMPLE_ESCAPES:
                        shown.append("\x1b" + char)
                    self.state = "text"
            elif self.state == "csi":
                if "@" <= char <= "~":
                    if self.valid_csi(char):
                        shown.append("\x1b[" + self.params + char)
                    self.state = "text"
                elif char == "\x1b":
                    self.state = "esc"
                elif len(self.params) < 81:
                    self.params += char
            elif self.state == "charset":
                self.state = "text"
            elif self.state == "opaque":
                if char == "\x07":
                    self.state = "text"
                elif char == "\x1b":
                    self.state = "opaque-esc"
            elif self.state == "opaque-esc":
                if char == "\\" or char == "\x07":
                    self.state = "text"
                elif char != "\x1b":
                    self.state = "opaque"
        return self.hide_secrets("".join(shown), final=final)


# Executed inside a private PID and mount namespace after dropping all root privileges.
GUEST_PTY = r'''
import ctypes
import errno
import pty
import resource
import selectors
import socket
import struct
import subprocess
import termios
import time

assert os.getuid()==os.geteuid()==65534 and os.getpid()==1 and not os.getgroups()
assert ctypes.CDLL(None).prctl(4,0,0,0,0)==0
os.umask(0o077)
packet=receive(sys.stdin.buffer,MAX_GUEST_PACKET)
if packet["offline"]:
    need({name for _,name in socket.if_nameindex()}=={"lo"})
workspace=Path("/workspace")
need(Path("/proc/sys/kernel/random/boot_id").read_text().strip()==packet["boot"])
files=unpack_tree(packet["files"])
for name,data in files.items():
    dest=workspace.joinpath(*valid(name))
    dest.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    with dest.open("x",encoding="utf-8") as out:
        out.write(data)
need(manifest(scan(workspace))==packet["expected"])
home=Path("/tmp/roam-terminal")
home.mkdir(mode=0o700)
env={
    "PATH":"/opt/roam-pi:/usr/local/bin:/usr/bin:/bin:/snap/bin","HOME":str(home),
    "TMPDIR":"/tmp","LANG":"C.UTF-8","TERM":"xterm-256color","COLORTERM":"truecolor",
    "XDG_CONFIG_HOME":str(home/"config"),"XDG_CACHE_HOME":str(home/"cache"),
    "XDG_DATA_HOME":str(home/"data"),"XDG_STATE_HOME":str(home/"state"),
    "PYTHONDONTWRITEBYTECODE":"1","GIT_CONFIG_NOSYSTEM":"1","GIT_TERMINAL_PROMPT":"0",
}
if packet["kind"]=="shell":
    need(packet["offline"] and not packet["relay"])
    argv=["/bin/bash","--noprofile","--norc","-i"]
    env["PS1"]=r"vault:\w\$ "
else:
    need(packet["kind"]=="opencode")
    binary=Path("/usr/local/bin/opencode")
    allowed=(Path("/usr/local/bin"),Path("/usr/local/lib"),Path("/usr/lib/node_modules"),Path("/opt/node-v22.24.0-linux-arm64/lib/node_modules"))
    if packet["base"]=="vault-pilot" and not os.path.lexists(binary):
        binary=Path("/opt/roam-pi/opencode")
        allowed=(Path("/opt/roam-pi"),)
    resolved=binary.resolve(strict=True)
    need(any(resolved.is_relative_to(parent) for parent in allowed))
    for path in (binary.parent,resolved,*resolved.parents):
        info=path.lstat()
        need(info.st_uid==0 and not info.st_mode&0o022 and not path.is_symlink())
    info=resolved.stat()
    need(resolved.is_file() and os.access(resolved,os.X_OK))
    # The stock npm package installs its native launcher as a second link.
    # Account for BOTH directory entries and trust only the root-owned package.
    if info.st_nlink!=1:
        need(info.st_nlink==2 and resolved.parts[-4:]==("@opencode","cli","bin","opencode.exe"))
        peer=resolved.parents[1]/"node_modules/@opencode/cli-linux-arm64/bin/opencode"
        need(peer.resolve(strict=True)==peer and peer.samefile(resolved))
        for component in peer.parents:
            meta=component.lstat()
            need(meta.st_uid==0 and not meta.st_mode&0o022 and not component.is_symlink())
    config={"autoupdate":False,"share":"disabled","mcp":{},
            "tools":{"webfetch":False,"websearch":False,"task":False,"skill":False}}
    env.update(OPENCODE_DISABLE_AUTOUPDATE="true",OPENCODE_DISABLE_EXTERNAL_SKILLS="true",
               OPENCODE_DISABLE_DEFAULT_PLUGINS="true",OPENCODE_DISABLE_LSP_DOWNLOAD="true")
    if "provider" in packet["relay"]:
        vals=packet["relay"]
        need(not packet["offline"] and packet["base"]=="vault-base")
        need(set(vals)=={"provider","model","baseURL","capability"})
        provider,model,token=vals["provider"],vals["model"],vals["capability"]
        need(re.fullmatch(r"ai_cap_[a-f0-9]{48}",token))
        need(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/:-]{0,119}",model))
        sdk,path,auth={
            "openai":("openai","openai/v1","OPENAI_API_KEY"),
            "anthropic":("anthropic","anthropic","ANTHROPIC_API_KEY"),
            "gemini":("google","gemini/v1beta","GEMINI_API_KEY"),
            "ollama":("ollama-cloud","ollama/v1","OLLAMA_API_KEY"),
            "openrouter":("openrouter","openrouter/v1","OPENROUTER_API_KEY")
        }[provider]
        need(re.fullmatch(r"http://127\.0\.0\.1:[0-9]{1,5}/"+path,vals["baseURL"]))
        baseURL=vals["baseURL"]+("/v1" if provider=="anthropic" else "")
        options={"baseURL":baseURL,"apiKey":"{env:"+auth+"}"}
        if provider=="openai":options["store"]=False
        config.update(provider={sdk:{"options":options,"models":{model:{"name":model}}}},
                      model=sdk+"/"+model,enabled_providers=[sdk])
        env[auth]=token
    elif packet["relay"]:
        vals=packet["relay"]
        need(not packet["offline"] and set(vals)=={"OPENAI_BASE_URL","OPENAI_API_KEY","model"})
        need(re.fullmatch(r"http://127\.0\.0\.1:[0-9]{1,5}/openai/v1",vals["OPENAI_BASE_URL"]))
        need(re.fullmatch(r"ai_cap_[a-f0-9]{48}",vals["OPENAI_API_KEY"]))
        model=vals["model"];need(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,119}",model))
        config.update(provider={"openai":{"options":{"baseURL":vals["OPENAI_BASE_URL"],"apiKey":"{env:OPENAI_API_KEY}","store":False},
                                            "models":{model:{"name":model,"options":{"store":False}}}}},
                      model="openai/"+model,enabled_providers=["openai"])
        env["OPENAI_API_KEY"]=vals["OPENAI_API_KEY"]
    else:
        need(packet["offline"])
        config["enabled_providers"]=[]
    env["OPENCODE_CONFIG_CONTENT"]=json.dumps(config)
    argv=[str(resolved),"/workspace"]
os.chdir(workspace)
for key,value in [(resource.RLIMIT_FSIZE,32*1024*1024),(resource.RLIMIT_NOFILE,256),
                  (resource.RLIMIT_CPU,600),(resource.RLIMIT_NPROC,128),(resource.RLIMIT_CORE,0)]:
    resource.setrlimit(key,(value,value))
child,master=pty.fork()
if child==0:
    try:os.execve(argv[0],argv,env)
    except OSError:os._exit(126)

def resize(rows,cols):
    need(type(rows) is int and 2<=rows<=80 and type(cols) is int and 2<=cols<=200)
    fcntl.ioctl(master,termios.TIOCSWINSZ,struct.pack("HHHH",rows,cols,0,0))

resize(24,80)
send({"event":"ready","boot":packet["boot"]})
framer=Lines(32768)
exit_code=None
ended=False
discard=False
last_resize=(24,80)
watch=selectors.DefaultSelector()
watch.register(sys.stdin.fileno(),selectors.EVENT_READ,"input")
watch.register(master,selectors.EVENT_READ,"output")
try:
    deadline=time.monotonic()+SESSION_SECONDS
    while not ended and time.monotonic()<deadline:
        for event,_mask in watch.select(0.12):
            if event.data=="output":
                try:data=os.read(master,8192)
                except OSError as error:
                    if error.errno!=errno.EIO:raise
                    data=b""
                if data:
                    send({"event":"output","data":base64.b64encode(data).decode()})
                else:
                    ended=True
            else:
                data=os.read(sys.stdin.fileno(),8192)
                if not data:
                    discard=True
                    ended=True
                    break
                for line in framer.push(data):
                    action=decode(line)
                    if action.get("op")=="io":
                        rows,cols=action["rows"],action["cols"]
                        if (rows,cols)!=last_resize:
                            resize(rows,cols)
                            last_resize=(rows,cols)
                        text=action["input"]
                        need(type(text) is str and len(text.encode("utf-16-le"))<=4096)
                        if text:
                            write_timed(master,text.encode("utf-8"),2)
                    elif action.get("op") in ("finish","discard"):
                        discard=action["op"]=="discard"
                        ended=True
                        break
                    else:raise ValueError("bad terminal input")
        if exit_code is None:
            pid,status=os.waitpid(child,os.WNOHANG)
            if pid:exit_code=os.waitstatus_to_exitcode(status)
    if not ended:
        discard=True
finally:
    watch.close()
    os.close(master)
    # Namespace PID 1 reaps the PTY and any children before reading the copy.
    until=time.monotonic()+2
    while True:
        descendants=[int(p.name) for p in Path("/proc").iterdir() if p.name.isdecimal() and int(p.name)>1]
        if not descendants:break
        need(time.monotonic()<until)
        for pid in descendants:
            try:os.kill(pid,signal.SIGKILL)
            except ProcessLookupError:pass
        while True:
            try:
                pid,status=os.waitpid(-1,os.WNOHANG)
                if not pid:break
                if pid==child:exit_code=os.waitstatus_to_exitcode(status)
            except ChildProcessError:
                break
        time.sleep(0.02)
if not discard:
    try:
        changed=scan(workspace,source=True)
        send({"event":"scratch","code":exit_code if exit_code is not None else 0,"files":pack_tree(changed)})
    except (OSError,ValueError):
        send({"event":"scratch-refused","code":exit_code if exit_code is not None else 1})
'''

NAMESPACE = r'''
import os, subprocess
def mount(*args):
    subprocess.run(["/usr/bin/mount",*args],check=True,stdin=subprocess.DEVNULL)
mount("--make-rprivate","/")
mount("-t","tmpfs","-o","size=48m,uid=65534,gid=65534,mode=0700,nosuid,nodev","tmpfs","/workspace")
mount("-t","tmpfs","-o","ro,mode=000,nosuid,nodev,noexec","tmpfs","/home")
mount("-t","tmpfs","-o","size=128m,mode=1777,nosuid,nodev","tmpfs","/tmp")
mount("-t","tmpfs","-o","size=32m,mode=1777,nosuid,nodev,noexec","tmpfs","/dev/shm")
if %r:
    mount("-t","tmpfs","-o","ro,mode=000,nosuid,nodev,noexec","tmpfs","/run")
    subprocess.run(["/usr/sbin/ip","link","set","lo","up"],check=True,stdin=subprocess.DEVNULL)
os.execv("/usr/bin/setpriv",["setpriv","--reuid=65534","--regid=65534","--clear-groups",
    "--no-new-privs","--bounding-set=-all","--","/usr/bin/python3","-I","-B","-c",%r])
'''

# Shared framing is copied verbatim into the two fixed Python programs.
WIRE = r'''
import base64
import selectors
import select
import signal
import subprocess
import time
MAX_GUEST_PACKET=32*1024*1024
SESSION_SECONDS=900

def decode(raw):
    data=json.loads(raw)
    need(type(data) is dict)
    return data

def receive(file,limit):
    raw=file.readline(limit+1)
    need(0<len(raw)<=limit and raw.endswith(b"\n"))
    return decode(raw)

def send(obj):
    data=json.dumps(obj,ensure_ascii=True,separators=(",",":")).encode("ascii")+b"\n"
    need(len(data)<=MAX_GUEST_PACKET)
    sys.stdout.buffer.write(data)
    sys.stdout.buffer.flush()

class Lines:
    def __init__(self,limit):
        self.pending=bytearray()
        self.limit=limit
    def push(self,data):
        self.pending.extend(data)
        while True:
            end=self.pending.find(b"\n")
            if end<0:
                need(len(self.pending)<self.limit)
                return
            need(end<self.limit)
            part=bytes(self.pending[:end])
            del self.pending[:end+1]
            yield part

def write_timed(fd,data,seconds):
    os.set_blocking(fd,False)
    deadline=time.monotonic()+seconds
    while data:
        remaining=deadline-time.monotonic()
        need(remaining>0 and select.select([],[fd],[],remaining)[1])
        try:data=data[os.write(fd,data):]
        except BlockingIOError:pass

def terminate(process):
    if process.poll() is None:
        try:os.killpg(process.pid,signal.SIGKILL)
        except ProcessLookupError:pass
    try:process.wait(timeout=4)
    except subprocess.TimeoutExpired:pass
'''

# The host never receives the scratch tree. The guest computes and retains it.
GUEST_BROKER = r'''
import platform
need(sys.platform=="linux" and platform.machine()=="aarch64" and os.getuid() not in (0,65534))
need(not any(x in Path("/proc/mounts").read_text() for x in (" virtiofs "," 9p "," fuse.sshfs ")))
os.umask(0o077)
request=receive(sys.stdin.buffer,MAX_GUEST_PACKET)
need(set(request)=={"boot","expected","kind","base","offline","relay"})
boot=Path("/proc/sys/kernel/random/boot_id")
need(boot.read_text().strip()==request["boot"])
need(request["kind"] in ("shell","opencode") and request["base"] in ("vault-pilot","vault-base"))
need(type(request["offline"]) is bool and type(request["relay"]) is dict)
workspace=Path("/workspace")
need(workspace.resolve()==workspace)
with folder(workspace,lock=True):
    originals=scan(workspace)
    need(manifest(originals)==request["expected"])
namespace=("/usr/bin/sudo","-n","/usr/bin/unshare","--mount","--mount-proc","--pid","--fork","--kill-child=KILL")
if request["offline"]:namespace+=("--net",)
command=[*namespace,"/usr/bin/python3","-I","-B","-c",NAMESPACE%(request["offline"],PTY_PROGRAM)]
child=subprocess.Popen(command,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                       env={"PATH":"/usr/bin:/bin"},start_new_session=True,cwd="/")
initial=json.dumps({**request,"files":pack_tree(originals)},ensure_ascii=True,separators=(",",":")).encode("ascii")+b"\n"
framer=Lines(MAX_GUEST_PACKET)
watch=selectors.DefaultSelector()
watch.register(sys.stdin.fileno(),selectors.EVENT_READ,"input")
watch.register(child.stdout.fileno(),selectors.EVENT_READ,"output")
try:
    need(len(initial)<=MAX_GUEST_PACKET)
    write_timed(child.stdin.fileno(),initial,12)
    ended=False
    deadline=time.monotonic()+SESSION_SECONDS+10
    while not ended and time.monotonic()<deadline:
        for event,_mask in watch.select(0.3):
            data=os.read(event.fd,65536)
            if not data:
                ended=True
                break
            if event.data=="input":
                write_timed(child.stdin.fileno(),data,4)
                continue
            for line in framer.push(data):
                result=decode(line)
                if result.get("event") in ("ready","output"):
                    send(result)
                    continue
                need(result.get("event") in ("scratch","scratch-refused"))
                code=result["code"]
                need(type(code) is int and -127<=code<=255)
                answer={"code":code,"hashes":request["expected"],"diff":""}
                if result["event"]=="scratch-refused":
                    answer["reviewRefused"]=True
                else:
                    try:
                        changed=unpack_tree(result["files"])
                        previous=request["expected"]
                        need(set(originals)<=set(changed))
                        for name,value in changed.items():
                            if originals.get(name)!=value:
                                need(not CAPABILITY.search(value))
                                need(not any(secret in value for secret in request["relay"].values() if secret.startswith("ai_cap_")))
                        with folder(workspace,lock=True):
                            need(boot.read_text().strip()==request["boot"] and manifest(scan(workspace))==previous)
                            diff=diff_text(originals,changed)
                            if diff:
                                target=Path("/tmp")/("vault-change-"+secrets.token_hex(16))
                                materialize(target,changed)
                                answer.update(candidate=target.name,after=manifest(changed),diff=diff)
                    except (OSError,ValueError):
                        answer["reviewRefused"]=True
                send({"event":"result","data":answer})
                ended=True
                break
finally:
    watch.close()
    terminate(child)
'''


def guest_program():
    tree = (HERE / "tree.py").read_text()
    tasks = (HERE / "tasks.py").read_text()
    worker = tree + "\n" + WIRE + "\n" + GUEST_PTY
    return tree + "\n" + tasks + "\n" + WIRE + "\nNAMESPACE=" + repr(NAMESPACE) + "\nPTY_PROGRAM=" + repr(worker) + "\n" + GUEST_BROKER


def terminal_ssh(v):
    # Use only the strictly checked endpoint and key pin from the relay helper.
    command = ssh_argv(v, 65535)
    require(command[-5:] == ["-R", "127.0.0.1:65535:127.0.0.1:65535", "--", "127.0.0.1", "/bin/cat"])
    safe = command[:-5]
    remote = shlex.join(["/usr/bin/python3", "-I", "-B", "-c", guest_program()])
    return [*safe, "-o", "EscapeChar=none", "-o", "ClearAllForwardings=yes", "-o", "PermitLocalCommand=no",
            "--", "127.0.0.1", remote]


def terminate(process):
    if process.poll() is None:
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait(timeout=4)


def write_child(process, data, seconds=3):
    fd = process.stdin.fileno()
    os.set_blocking(fd, False)
    deadline = time.monotonic() + seconds
    while data:
        remaining = deadline - time.monotonic()
        require(remaining > 0 and select.select([], [fd], [], remaining)[1], "Terminal input timed out")
        try:
            data = data[os.write(fd, data):]
        except BlockingIOError:
            continue


class TerminalWorker:
    def __init__(self, row, process, expected, transient=()):
        self.row = row
        self.process = process
        self.expected = expected
        self.filter = ScreenFilter(transient)
        self.screen = ""
        self.origin = 0
        self.result = None
        self.active = time.monotonic()
        self.ready = False
        self.exited = False
        self.claimed = False
        self.stop = False
        self.content_lock = threading.Condition()
        self.input_lock = threading.Lock()
        self.client_size = (24, 80)

    def append(self, content):
        self.screen += content
        if len(self.screen) > RING_CHARS:
            overflow = len(self.screen) - RING_CHARS
            self.origin += overflow
            self.screen = self.screen[overflow:]
        require(self.origin + len(self.screen) <= MAX_OWNER_OUTPUT, "Terminal output limit exceeded")

    def read_guest(self):
        try:
            limit = MAX_SOCKET_RESPONSE
            with self.process.stdout:
                while True:
                    line = self.process.stdout.readline(limit + 1)
                    if not line:
                        break
                    require(len(line) <= limit and line.endswith(b"\n"))
                    event = decode(line)
                    with self.content_lock:
                        kind = event.get("event")
                        if kind == "ready":
                            require(not self.ready and event.get("boot") == self.row["boot"])
                            self.ready = True
                        elif kind == "output":
                            require(self.ready and self.result is None)
                            content = base64.b64decode(event["data"], validate=True)
                            require(len(content) <= 8192)
                            self.append(self.filter.feed(content))
                        elif kind == "result":
                            require(self.ready and self.result is None)
                            self.result = self.check_result(event["data"])
                        else:
                            raise ValueError("Unknown guest terminal record")
                        self.content_lock.notify_all()
        except (OSError, TypeError, KeyError, ValueError):
            terminate(self.process)
        finally:
            with self.content_lock:
                try:
                    self.append(self.filter.feed(b"", final=True))
                except ValueError:
                    pass
                self.exited = True
                self.content_lock.notify_all()

    def check_result(self, data):
        require(type(data) is dict and type(data.get("code")) is int and -127 <= data["code"] <= 255
                and data.get("hashes") == self.expected)
        require(type(data.get("diff")) is str and len(data["diff"].encode()) <= 120000)
        allowed = {"code", "hashes", "diff", "candidate", "after", "reviewRefused"}
        require(set(data) <= allowed)
        if data.get("candidate"):
            require(re.fullmatch(r"vault-change-[a-f0-9]{32}", data["candidate"])
                    and type(data.get("after")) is dict and data["diff"])
            require("reviewRefused" not in data)
            require(set(self.expected) <= set(data["after"]) and len(data["after"]) <= 4096)
            for value in data["after"].values():
                require(type(value) is str and ACCESS_KEY.fullmatch(value))
        else:
            require("after" not in data and data["diff"] == "")
        return data

    def send_input(self, obj):
        with self.input_lock:
            write_child(self.process, packet(obj))

    def response(self, request):
        action = request.get("op")
        self.active = time.monotonic()
        if action == "ping":
            with self.content_lock:
                return {"state": "exited" if self.exited else "running" if self.ready else "starting"}
        if action == "io":
            entry = terminal_request(request)
            size = (entry["rows"], entry["cols"])
            with self.content_lock:
                require(self.ready)
                finished = self.exited or self.result is not None
            if not finished and (entry["input"] or self.client_size != size):
                self.send_input({"op": "io", "input": entry["input"], "rows": size[0], "cols": size[1]})
                self.client_size = size
            with self.content_lock:
                until = self.origin + len(self.screen)
                require(entry["cursor"] <= until)
                start_at = max(entry["cursor"], self.origin) - self.origin
                output = self.screen[start_at:start_at + READ_CHARS]
                finished = self.exited or self.result is not None
                answer = {"id": self.row["id"], "output": output, "cursor": start_at + self.origin + len(output),
                          "state": "exited" if finished and start_at + len(output) == len(self.screen) else "running"}
                if entry["cursor"] < self.origin:
                    answer["reset"] = True
                if finished:
                    answer["exitCode"] = self.result["code"] if self.result else 1
                return answer
        if action == "finish":
            with self.content_lock:
                ended = self.exited or self.result is not None
            if not ended:
                self.send_input({"op": "finish"})
            deadline = time.monotonic() + FINISH_SECONDS
            with self.content_lock:
                while self.result is None and not self.exited:
                    remaining = deadline - time.monotonic()
                    require(remaining > 0, "Guest terminal did not complete its review")
                    self.content_lock.wait(remaining)
                require(self.result is not None, "Guest terminal exited without a verified review")
                return self.result
        if action == "discard":
            with self.content_lock:
                ended = self.exited or self.result is not None
            if not ended:
                try:
                    self.send_input({"op": "discard"})
                except (OSError, ValueError):
                    pass
            return {}
        raise ValueError("Unknown terminal control")


def remove_candidate(v, boot, result):
    if result and result.get("candidate"):
        # Only this helper's exact encrypted-guest candidate may be discarded.
        try:
            v.guest("discard", boot, task={"candidate": result["candidate"], "after": result["after"]})
        except Exception:
            pass


def serve_request(client, worker):
    client.settimeout(2)
    with client.makefile("rb") as stream:
        line = stream.readline(MAX_SOCKET_REQUEST + 1)
    require(0 < len(line) <= MAX_SOCKET_REQUEST and line.endswith(b"\n"))
    raw = decode(line)
    require(raw.get("id") == worker.row["id"] and type(raw.get("auth")) is str
            and secrets.compare_digest(raw["auth"], worker.row["key"]), "Unauthenticated terminal request")
    require(raw.get("op") == "discard" or time.time() < worker.row["expires"], "Terminal grant expired")
    reply = worker.response(raw)
    client.sendall(packet({"ok": True, "result": reply}))
    if raw["op"] == "finish":
        worker.claimed = True
        worker.stop = True
    elif raw["op"] == "discard":
        worker.stop = True


def expire_transport(worker, relay, access):
    if relay and (worker.exited or worker.result is not None):
        access.close()
        return None
    return relay


def serve():
    raw = sys.stdin.buffer.readline(4097)
    require(0 < len(raw) <= 4096)
    start = decode(raw)
    require(set(start) == {"root", "alias", "row", "kind", "plan"})
    config = local_directory(Path(start["root"]))
    v = Engine(config, start["alias"])
    registry_path = registry(v)
    row = read_info(registry_path)
    require(row == start["row"])
    socket_root = local_directory(ROOT_TEMP / row["root"])
    process = None
    reader = None
    worker = None
    relay = None
    try:
        key, baseline, lease = launch_plan(v, row["boot"], start["kind"])
        require(key == start["plan"])
        transport = terminal_ssh(v)
        if native_selected(v, start["kind"]):
            from native_provider import open_native, native_fingerprint
            relay = open_native(v, row["boot"], approved=native_fingerprint(lease))
        elif lease:
            relay = open_relay(v, row["boot"], approved=lease_fingerprint(lease))
        with ExitStack() as access, socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
            capability = access.enter_context(relay) if relay else {}
            if lease:
                capability = {**capability, "model": lease.model}
            require(authorized_state(v, row["boot"])["files"] == baseline)
            process = subprocess.Popen(transport, cwd=config, env=SAFE_ENV, stdin=subprocess.PIPE,
                                       stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True, close_fds=True)
            guest_init = {"boot": row["boot"], "expected": baseline, "kind": start["kind"],
                          "base": v.base, "offline": not lease, "relay": capability}
            require(time.time() < row["expires"], "Terminal grant expired before launch")
            write_child(process, packet(guest_init), seconds=10)
            worker = TerminalWorker(row, process, baseline, (capability.get("OPENAI_API_KEY", ""),capability.get("capability","")))
            reader = threading.Thread(name="vault-terminal-output", target=worker.read_guest, daemon=True)
            reader.start()
            endpoint = socket_root / "sock"
            server.bind(str(endpoint))
            endpoint.chmod(0o600)
            server.listen(2)
            server.settimeout(0.35)
            while not worker.stop and time.time() < row["expires"] and time.monotonic() - worker.active < IDLE_SECONDS:
                # Close the reverse tunnel on process exit. The local socket may
                # still serve bounded output and the final diff for owner review.
                relay = expire_transport(worker, relay, access)
                try:
                    client, _ = server.accept()
                except socket.timeout:
                    continue
                with client:
                    try:
                        serve_request(client, worker)
                    except (ValueError, OSError, TypeError, KeyError):
                        try:
                            client.sendall(packet({"ok": False, "error": "Terminal operation refused"}))
                        except OSError:
                            pass
    finally:
        if process:
            terminate(process)
        if reader:
            reader.join(4)
        if worker and not worker.claimed:
            remove_candidate(v, row["boot"], worker.result)
        forget_info(registry_path, row)
        if local_directory(socket_root) == socket_root:
            shutil.rmtree(socket_root)


if __name__ == "__main__":
    if sys.argv[1:] != ["serve"]:
        sys.exit(2)
    try:
        serve()
    except Exception:
        sys.exit(1)
