"""Exercise stock password-manager profiles with isolated native CLI doubles.

Profile enrollment, plan and execution are real. The encrypted mount and VM
boundary use scratch inventory. Roman's pinned credential process and request
handler run against synthetic keys and in-memory HTTP transport.
"""

import argparse
from contextlib import nullcontext
from io import BytesIO
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "profiles"), str(ROOT / "backend")]
import credential_sources
import profile_backend as profiles
from relay import ACTIVITY_PIN, PROXY_PIN, load_pinned


CAPABILITY = "ai_cap_" + "7" * 48
PROFILE_NAMES = {"op":"1Password", "pass-cli":"Proton Pass", "keepassxc-cli":"KeePassXC"}
DOUBLES = r'''
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int same(const char *left, const char *right) { return strcmp(left,right) == 0; }

int main(int argc, char **argv) {
    const char *home = getenv("HOME");
    const char *slash = strrchr(argv[0], '/');
    const char *name = slash ? slash+1 : argv[0];
    char path[4096], mode[40] = "";
    if (!home || snprintf(path,sizeof(path),"%s/cli-calls",home) >= (int)sizeof(path)) return 30;
    FILE *record = fopen(path,"a");
    if (!record) return 31;
    fprintf(record,"%s\n",name);
    fclose(record);

    if (same(name,"op")) {
        if (argc != 3 || !same(argv[1],"read") ||
            !same(argv[2],"op://FixtureVault/FixtureRecord/field")) return 32;
    } else if (same(name,"pass-cli")) {
        if (argc != 4 || !same(argv[1],"item") || !same(argv[2],"view") ||
            !same(argv[3],"pass://FixtureVault/FixtureRecord/field")) return 33;
    } else if (same(name,"keepassxc-cli")) {
        if (snprintf(path,sizeof(path),"%s/FixtureDatabase.kdbx",home) >= (int)sizeof(path)) return 34;
        if (argc != 7 || !same(argv[1],"show") || !same(argv[2],"-s") || !same(argv[3],"-a") ||
            !same(argv[4],"password") || !same(argv[5],path) || !same(argv[6],"FixtureGroup/FixtureRecord")) return 35;
        FILE *database = fopen(path,"r");
        if (!database) return 36;
        int synthetic = fgetc(database);
        fclose(database);
        if (synthetic != 'X') return 37;
    } else return 38;

    if (snprintf(path,sizeof(path),"%s/fixture-mode",home) >= (int)sizeof(path)) return 39;
    FILE *control = fopen(path,"r");
    if (control) {
        (void)fgets(mode,sizeof(mode),control);
        fclose(control);
    }
    fprintf(stdout,"synthetic-manager-matrix-key-%s\n",name);
    if (same(mode,"exit")) {
        fprintf(stderr,"synthetic-manager-matrix-key-%s\n",name);
        return 23;
    }
    if (same(mode,"multiline")) puts("second unexpected line");
    return 0;
}
'''


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def refused(f, contains=None):
    try:
        f()
    except ValueError as error:
        if contains is not None:
            require(contains in str(error), "Operation failed for an unexpected reason")
        return
    raise AssertionError("An unapproved operation was accepted")


def clean_result(value, markers):
    text = json.dumps(value, ensure_ascii=False)
    require(all(marker not in text for marker in markers), "Private data escaped fixture results")


def build_doubles(scratch):
    program = scratch / "manager-double.c"
    program.write_text(DOUBLES)
    executable = scratch / "manager-double"
    subprocess.run(["/usr/bin/clang", "-std=c11", "-Wall", "-Werror", str(program), "-o", str(executable)],
                   check=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                   env={"LANG": "C", "PATH": "/usr/bin:/bin"}, timeout=30)
    return executable


class MemorySocket:
    def __init__(self, request):
        self.source = BytesIO(request)
        self.answer = BytesIO()

    def settimeout(self, _seconds):
        pass

    def makefile(self, mode, *_):
        require(mode == "rb", "Unexpected request I/O")
        return self.source

    def sendall(self, data):
        self.answer.write(data)


def memory_request(module, server, target, token=CAPABILITY, method="GET"):
    request = (f"{method} {target} HTTP/1.1\r\nHost: 127.0.0.1\r\n"
               f"Authorization: Bearer {token}\r\nCookie: fixture-account-override\r\n"
               "Connection: close\r\nContent-Length: 0\r\n\r\n").encode()
    stream = MemorySocket(request)
    module.ProxyHandler(stream, ("127.0.0.1", 0), server)
    reply = stream.answer.getvalue()
    status = int(reply.split(b" ", 2)[1])
    return status, reply


def proxy_boundary(module, activity, services, keys, rule, target, key, audit_path):
    tls = []

    class Response:
        status = 200
        reason = "OK"
        headers = ()

        def getheader(self, _header, default=None):
            return default

        def getheaders(self):
            return [("Content-Length", "2")]

        def read(self, _size):
            if getattr(self,"sent",False):
                return b""
            self.sent=True
            return b"{}"

    class FakeTLS:
        def __init__(self, host, port, **_):
            require((host,port) == (services[rule].upstream_host,443), "Wrong TLS origin")
            self.host = host

        def request(self, method, path, body, headers):
            tls.append((self.host,method,path,body,headers))

        def getresponse(self):
            return Response()

        def close(self):
            pass

    audit_path.touch(mode=0o600,exist_ok=False)
    recorder = activity.Recorder(str(audit_path), [key,CAPABILITY])
    recorder.ready([rule])
    transport = SimpleNamespace(
        cap_token=CAPABILITY, providers=services, secrets=keys, overrides={},
        ssl_context=None, reserve_buffer=lambda _: True, release_buffer=lambda _: None,
        activity=recorder, verbose=False,
    )
    with patch.object(module, "http", SimpleNamespace(client=SimpleNamespace(HTTPSConnection=FakeTLS))):
        accepted, response = memory_request(module,transport,target)
        denied, blocked = memory_request(module,transport,f"/{rule}/denied-{key}?cap={CAPABILITY}")
        unauthorized, failure = memory_request(module,transport,target,token="synthetic-invalid-capability")
        method, wrong_method = memory_request(module,transport,target,method="POST")
    recorder.close()
    require((accepted,denied,unauthorized,method)==(200,403,401,403) and len(tls)==1,
            "Wrong route or guest token reached the pinned proxy")
    _, verb, remote, body, headers = tls[0]
    require(verb=="GET" and remote==services[rule].path_prefix+target[len(rule)+1:] and body==b"",
            "Unexpected upstream method or route")
    require(headers.get(services[rule].auth_header)==services[rule].auth_prefix+key
            and CAPABILITY not in str(headers), "Wrong credential reached synthetic upstream")
    # Roman's denial JSON can echo a client-supplied path. Its activity logger
    # redacts the same path. Check the response sent to a normal authorized caller.
    for payload in (response,failure,wrong_method):
        require(key.encode() not in payload and CAPABILITY.encode() not in payload,
                "Credential reached a normal guest response")
    log=audit_path.read_text()
    require(key not in log and CAPABILITY not in log and "[hidden]" in log,
            "Pinned proxy activity did not redact fixture credentials")
    return {"accepted":accepted, "route_denied":denied, "wrong_token":unauthorized, "post_denied":method}


class LabProfiles(profiles.Profiles):
    def _environment(self, config=None):
        core = profiles.read(profiles.private_file(self.root/"vault.json"))
        scratch = self.root.parent
        self.home, self.upstream, self.volume, self.bundle = (
            scratch/"home",Path(core["upstream"]),scratch/"volume",scratch/"no-real-bundle",
        )
        self.lima, self.services = self.volume/"lima", self.home/"services.json"
        self.tools = [scratch/"tools",Path("/usr/bin"),Path("/bin")]
        self.public_projects = {}
        self.env = {
            "HOME":str(self.home),"USER":"dummy-local-owner","LOGNAME":"dummy-local-owner","LANG":"C.UTF-8",
            "PATH":":".join(map(str,self.tools)),"AI_VAULT_RSYNC":"/usr/bin/rsync",
        }
        for relative, pin in core["pins"].items():
            require(profiles.digest(profiles.safe(self.upstream/relative).read_bytes())==pin,
                    "The pinned upstream source differs")
        return profiles.token(core)

    def _machines(self):
        vm_area = self.root.parent/"volume/lima"
        rows = {}
        for path in vm_area.iterdir():
            rows[path.name] = {"name":path.name,"status":"Stopped","config":{
                "vmType":"vz","arch":"aarch64","os":"Linux","mounts":[],
                "networkOpts":{"hostLoopback":False},"propagateProxyEnv":False,"ssh":{},
                "portForwards":[{"ignore":True,"proto":"any","guestPortRange":[1,65535]}],
            }}
        return rows

    def _command(self,args,cwd=None,env=None,stdin=None,timeout=45,terminal=False):
        args = list(map(str,args))
        if len(args)==6 and args[:4]==["python3","-I","-B","-c"] and args[-1]==str(self.upstream/"bin/ai-proxy"):
            return super()._command([sys.executable,*args[1:]],cwd=cwd,env=env,stdin=stdin,timeout=8)
        if args[:3] == ["limactl","clone","vault-base"]:
            require("--mount-none" in args and "--start=false" in args, "Synthetic clone had an unexpected profile")
            destination=self.lima/args[3]
            require(re.fullmatch(r"roamopt-[a-f0-9]{12}",args[3]), "Invalid test clone name")
            destination.mkdir(mode=0o700)
            (destination/"lima.yaml").write_text("isolated scratch VM inventory")
            (destination/"disk").write_bytes(b"isolated synthetic disk")
            return 0,b""
        if args[:4]==["/bin/zsh","-f",str(ROOT/"profiles/action.zsh"),"linux-copy-run"]:
            require(cwd is not None and cwd != self.root.parent/"project"
                    and (cwd/"fixture.py").read_text()=="print('disposable matrix')\n",
                    "Guest launch did not select the enrolled copy")
            return self.launch(env, terminal)
        raise AssertionError("Test refused an actual VM, mount or external command")


def per_manager(scratch, upstream, binary, manager):
    host_root = scratch / manager
    rules_dir = host_root/"home"
    volume = host_root/"volume/lima/vault-base"
    tools = host_root/"tools"
    config = host_root/"config"
    source = host_root/"project"
    for path in (config, rules_dir, tools, volume, source):
        path.mkdir(mode=0o700,parents=True)
    (volume/"disk").write_bytes(b"isolated synthetic template disk")
    (volume/"lima.yaml").write_text("fixture file")
    (source/"fixture.py").write_text("print('disposable matrix')\n")
    (rules_dir/"FixtureDatabase.kdbx").write_bytes(b"X synthetic database marker")
    exe=tools/manager
    shutil.copyfile(binary,exe)
    exe.chmod(0o700)
    pin=credential_sources.binary_digest(exe)
    core={"upstream":str(upstream),"pins":{"bin/ai-proxy":PROXY_PIN,"bin/ai_vault_activity.py":ACTIVITY_PIN}}
    profiles.save(config/"vault.json",core)
    command={"op":["op","read","op://FixtureVault/FixtureRecord/field"],
             "pass-cli":["pass-cli","item","view","pass://FixtureVault/FixtureRecord/field"],
             "keepassxc-cli":["keepassxc-cli","show","-s","-a","password","FixtureDatabase.kdbx","FixtureGroup/FixtureRecord"]}[manager]
    rule = "github" if manager == "op" else "fixture-service"
    github = "fixture-owner/fixture-repo" if rule=="github" else ""
    custom = [] if github else [rule]
    rules={rule:{"key_command":command}}
    if not github:
        rules[rule].update(url="https://service.fixture.invalid/api",allow=["GET /notes"])
    rules_path=rules_dir/"services.json"
    profiles.save(rules_path,rules)
    fixture_key="synthetic-manager-matrix-key-"+manager
    hidden=[str(exe),"FixtureVault","FixtureRecord","FixtureDatabase.kdbx",fixture_key,CAPABILITY]
    module = load_pinned(SimpleNamespace(src=upstream,c=core),"bin/ai-proxy",PROXY_PIN)
    activity = load_pinned(SimpleNamespace(src=upstream,c=core),"bin/ai_vault_activity.py",ACTIVITY_PIN)
    with patch.object(profiles, "Profiles", LabProfiles):
        profiles.enroll(config,"demo","linux-copy",source,["/usr/bin/python3","-I","fixture.py"],
                        services=custom,github=github,manager_pins={manager:pin})
    host=LabProfiles(config)
    results=[]

    def launch(env,terminal):
        require(terminal==(manager=="keepassxc-cli"), "KeePassXC terminal policy differs")
        require(env["ROAM_PROFILE_AI"]=="0" and env["ROAM_PROFILE_SCOPES"]==rule,
                "Profile exposed an unrequested credential")
        projected=profiles.private_file(Path(env["AI_VAULT_SERVICES"]))
        data=json.loads(projected.read_text())
        require(set(data)=={rule} and data[rule]["key_command"][0]==str(exe), "Wrong projected credential rule")
        command=[sys.executable,"-I","-B",str(upstream/"bin/ai-proxy"),"--no-ai-keys","--print-service-keys"]
        if github:
            command += ["--github",github]
        else:
            command += ["--service",rule]
        upstream_cli=subprocess.run(command,cwd=host.home,env=env,stdin=subprocess.DEVNULL,capture_output=True,timeout=8)
        if upstream_cli.returncode:
            require(upstream_cli.stdout==b"", "Failed manager returned a key")
            results.append("exit" if b"failed (exit 23)" in upstream_cli.stderr else "multiline" if
                           b"must print only the key" in upstream_cli.stderr else "unknown")
            return upstream_cli.returncode,upstream_cli.stderr
        values=json.loads(upstream_cli.stdout)
        require(values=={rule:fixture_key}, "Key resolver returned the wrong credential")
        guest={"PATH":"/usr/bin:/bin","AI_VAULT_TOKEN":CAPABILITY,
               "AI_VAULT_"+rule.replace("-","_").upper()+"_URL":"http://127.0.0.1:14321/"+rule}
        def guard(candidate):
            return subprocess.run(["/bin/bash",str(ROOT/"profiles/guest-proxy.sh"),"0",rule,"/usr/bin/true"],
                                  env={**guest,"AI_VAULT_TOKEN":candidate},
                                  stdin=subprocess.DEVNULL,capture_output=True,timeout=4)
        require(guard(CAPABILITY).returncode==0 and guard(fixture_key).returncode==78,
                "The real guest guard accepted a host credential")
        services=module.load_services(github,custom,str(projected))
        target="/github/issues" if github else f"/{rule}/notes"
        evidence=proxy_boundary(module,activity,services,values,rule,target,fixture_key,rules_dir/"activity.jsonl")
        results.append(evidence)
        return 0,b""

    host.launch=launch
    approved=host.plan("demo","run")
    require(PROFILE_NAMES[manager] in approved["body"], "Owner preview omitted credential manager")
    clean_result(approved,hidden)
    refused(lambda:host.execute("demo","run","0"*64),"changed after review")
    real=exe.read_bytes()
    exe.write_bytes(real+b"unapproved change")
    refused(lambda:host.execute("demo","run",approved["key"]),"enrolled digest")
    exe.write_bytes(real)
    before=rules_path.read_bytes()
    rules[rule]["key_command"]=["/bin/sh","-c","unapproved"]
    profiles.save(rules_path,rules)
    refused(lambda:host.execute("demo","run",approved["key"]),"enrolled password manager")
    rules_path.write_bytes(before)
    refused_tty=False
    if manager=="keepassxc-cli":
        refused(lambda:host.execute("demo","run",approved["key"]),"owner terminal")
        refused_tty=True
    require(not (rules_dir/"cli-calls").exists(), "Denied approval executed a credential helper")
    host.local_terminal=manager=="keepassxc-cli"
    mode_file=rules_dir/"fixture-mode"
    with patch.object(os,"isatty",return_value=host.local_terminal) if host.local_terminal else nullcontext():
        result=host.execute("demo","run",approved["key"])
        require(result["status"]=="Finished" and results[-1]=={"accepted":200,"route_denied":403,"wrong_token":401,"post_denied":403},
                "Approved synthetic credential workflow failed")
        clean_result(result,hidden)
        for mode in ("exit","multiline"):
            mode_file.write_text(mode)
            after=host.plan("demo","run")
            failed=host.execute("demo","run",after["key"])
            require(failed["status"]=="Failed" and results[-1]==mode, "Credential CLI failure did not fail closed")
            clean_result(failed,hidden)
    require((rules_dir/"cli-calls").read_text().splitlines()==[manager]*3, "Unexpected credential CLI invocation")
    require(not list((host.volume/"roam-profiles").glob("*/rules-*")), "Private rule staging was not removed")
    require((source/"fixture.py").read_text()=="print('disposable matrix')\n", "Enrolled source changed")
    return {"manager":PROFILE_NAMES[manager],"scope":"GitHub read-only" if github else "Read-only custom service",
            "credential_injected_to_mock_tls":True,"approval_and_binary_pin_refused":True,
            "exit_and_multiline_refused":True,"guest_capability_only":True,"activity_redacted":True,
            "owner_terminal_required":refused_tty}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream",type=Path,required=True,help="Pinned local Roman AI Vault checkout")
    args=parser.parse_args()
    upstream=args.upstream.resolve(strict=True)
    earlier=os.umask(0o077)
    try:
        with tempfile.TemporaryDirectory(prefix="vault-manager-matrix-") as directory:
            scratch=Path(directory).resolve()
            double=build_doubles(scratch)
            results=[per_manager(scratch,upstream,double,manager) for manager in PROFILE_NAMES]
        print(json.dumps({"tested":results,"scope":"Native CLI doubles, pinned upstream credential code, in-memory HTTP/TLS and VM boundary"},
                         ensure_ascii=False,separators=(",",":")))
    finally:
        os.umask(earlier)


if __name__=="__main__":
    main()
