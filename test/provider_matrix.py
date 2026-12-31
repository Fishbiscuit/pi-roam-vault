"""Exercise all five stock-provider terminal routes against local TLS fixtures."""

import argparse
import ast
from contextlib import ExitStack, contextmanager
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import sys
import tempfile
import threading
from types import SimpleNamespace
from urllib.parse import parse_qsl, urlsplit
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
import interactive
import native_provider
from relay import ACTIVITY_PIN, PROXY_PIN

LOOPBACK = "127.0.0.1"
BOOT = "12345678-1234-1234-1234-123456789abc"
HOST_KEY = "synthetic-keychain-value-never-a-real-credential"
STREAM = b'data: {"fixture":"provider-matrix"}\n\ndata: [DONE]\n\n'
ORIGINAL_HTTPS = http.client.HTTPSConnection
PROFILE_CASES = {
    "openai": ("openai", "OPENAI_API_KEY", "/responses", "trial-model"),
    "anthropic": ("anthropic", "ANTHROPIC_API_KEY", "/messages", "trial-model"),
    "gemini": ("google", "GEMINI_API_KEY", "/models/trial-model:streamGenerateContent", "trial-model"),
    "openrouter": ("openrouter", "OPENROUTER_API_KEY", "/chat/completions", "fixture/trial-model"),
    "ollama": ("ollama-cloud", "OLLAMA_API_KEY", "/chat/completions", "trial-model:v1"),
}


def require(condition, message):
    if not condition:
        raise AssertionError(message)


@contextmanager
def tls_fixture(root):
    """A transient test CA and server on loopback, with certificate checking on."""
    config, key, cert = (root / name for name in ("tls.cnf", "tls.key", "tls.crt"))
    config.write_text("""[req]
distinguished_name=subject
x509_extensions=extensions
prompt=no
[subject]
CN=Roam Vault synthetic loopback
[extensions]
subjectAltName=IP:127.0.0.1
basicConstraints=critical,CA:TRUE
""")
    subprocess.run(["/usr/bin/openssl", "req", "-x509", "-newkey", "rsa:2048",
                    "-nodes", "-days", "1", "-config", str(config), "-keyout", str(key), "-out", str(cert)],
                   check=True, timeout=10, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                   env={"PATH":"/usr/bin:/bin", "LANG":"C"})
    observed = []

    class Fixture(BaseHTTPRequestHandler):
        def do_POST(self):
            size = int(self.headers["Content-Length"])
            require(0 < size < 65536, "Fixture received an unexpected body size")
            data = json.loads(self.rfile.read(size))
            observed.append({"method": self.command, "target": self.path,
                             "headers": dict(self.headers.items()), "body": data})
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Connection", "close")
            self.end_headers()
            for chunk in STREAM.splitlines(keepends=True):
                self.wfile.write(chunk)
                self.wfile.flush()

        def log_message(self, *_):
            pass

    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(certfile=str(cert), keyfile=str(key))
    client_context = ssl.create_default_context(cafile=str(cert))
    require(client_context.check_hostname and client_context.verify_mode == ssl.CERT_REQUIRED,
            "TLS fixture must check its certificate and endpoint")
    with ThreadingHTTPServer((LOOPBACK, 0), Fixture) as server:
        server.socket = server_context.wrap_socket(server.socket, server_side=True)
        worker = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        worker.start()
        try:
            yield server.server_port, client_context, observed
        finally:
            server.shutdown()
            worker.join(timeout=3)
            require(not worker.is_alive(), "TLS fixture did not close")


def guest_configuration(capability, provider, model, port):
    """Run just the production guest OpenCode configuration AST in a scratch context."""
    script = ast.parse(interactive.GUEST_PTY)
    condition = ast.parse('"provider" in packet["relay"]', mode="eval")
    nodes = [node for node in ast.walk(script) if isinstance(node, ast.If)
             and ast.dump(node.test) == ast.dump(condition.body)]
    require(len(nodes) == 1, "Could not identify the exact native OpenCode configuration branch")
    selected_branch = ast.Module(body=nodes, type_ignores=[])
    env = {"HOME": "/tmp/guest-fixture"}
    namespace = {"config": {}, "env": env,
                 "packet": {"offline": False, "base": "vault-base", "relay": capability},
                 "need": lambda condition: require(condition, "Guest configuration refused the approved capability"),
                 "re": re}
    exec(compile(selected_branch, "<interactive guest configuration>", "exec"), namespace)
    sdk, auth, _, _ = PROFILE_CASES[provider]
    options = namespace["config"]["provider"][sdk]["options"]
    require(namespace["config"]["enabled_providers"] == [sdk] and namespace["config"]["model"] == sdk + "/" + model
            and set(namespace["config"]["provider"][sdk]["models"]) == {model}, "Guest enrolled another provider or model")
    expected_url = capability["baseURL"] + ("/v1" if provider == "anthropic" else "")
    require(options["apiKey"] == "{env:" + auth + "}" and options["baseURL"] == expected_url,
            "Guest SDK credential or base URL differs")
    require(set(env) == {"HOME", auth} and env[auth] == capability["capability"]
            and HOST_KEY not in str(namespace["config"]) + str(env), "Guest observed host credential")
    parsed = urlsplit(options["baseURL"])
    require(parsed.scheme == "http" and parsed.hostname == LOOPBACK and parsed.port == port,
            "Guest SDK endpoint left the scoped loopback")
    return parsed.path, env[auth]


def send_request(port, target, provider, capability, body, method="POST"):
    content = json.dumps(body).encode()
    headers = {"Content-Type":"application/json", "Accept":"text/event-stream",
               "Cookie":"untrusted=fixture", "OpenAI-Organization":"untrusted-org",
               "X-Goog-User-Project":"untrusted-project", "X-Forwarded-For":"untrusted-forward"}
    if provider == "anthropic":
        headers["x-api-key"] = capability
        headers["anthropic-version"] = "2023-06-01"
    elif provider == "gemini":
        headers["x-goog-api-key"] = capability
    else:
        headers["Authorization"] = "Bearer " + capability
    conn = http.client.HTTPConnection(LOOPBACK, port, timeout=3)
    try:
        conn.request(method, target, body=content, headers=headers)
        response = conn.getresponse()
        value = response.read(65536)
        require(HOST_KEY.encode() not in value, "Host Keychain value escaped in the fixture response")
        return response.status, value
    finally:
        conn.close()


def ensure_refused(fn, message):
    try:
        fn()
    except (ValueError, ConnectionRefusedError, ConnectionResetError):
        return
    raise AssertionError(message)


def single_provider(root, src, name, tls_port, tls_context, observed):
    sdk, _, route, model = PROFILE_CASES[name]
    _, upstream_host, prefix, header, auth_prefix, _, _ = native_provider.PROFILES[name]
    volume = root / name
    volume.mkdir(mode=0o700)
    requested = []
    key_reads = []
    tunnels = []
    v = SimpleNamespace(
        src=src, vol=volume, vm="roam-123456789abcde", base="vault-base", relay=False,
        providers=True, agent="provider", project={"provider":name,"model":model},
        c={"pins":{"bin/ai-proxy":PROXY_PIN,"bin/ai_vault_activity.py":ACTIVITY_PIN}},
        state=lambda:{"files":{"fixture.py":"a"*64}}, status=lambda:{"state":"Running"}, witness=lambda:BOOT,
    )

    def connect_exact(host, port, **kw):
        require(host == upstream_host and port == 443 and "context" in kw, "Wrong pinned TLS origin")
        requested.append((host, port))
        return ORIGINAL_HTTPS(LOOPBACK, tls_port, timeout=3, context=tls_context)

    def fixture_loader(*args):
        module = real_loader(*args)
        # Substitute only this pinned module's DNS/dial boundary, keeping TLS
        # certificate verification and every HTTP/parser/proxy path real.
        module.http = SimpleNamespace(client=SimpleNamespace(HTTPSConnection=connect_exact))
        return module

    real_loader = native_provider.load_pinned

    def test_key(_module, spec):
        require(spec.name == name and spec.env_var == PROFILE_CASES[name][1], "Wrong Keychain service selected")
        key_reads.append(spec.name)
        return HOST_KEY

    @contextmanager
    def test_tunnel(machine, port):
        require(machine is v and 1024 <= port <= 65535, "Wrong reverse tunnel VM or port")
        tunnels.append(("open",port))
        try:
            yield
        finally:
            tunnels.append(("closed",port))

    marked = len(observed)
    with patch.object(native_provider,"load_owner_key",side_effect=test_key), \
            patch.object(native_provider,"reverse_tunnel",side_effect=test_tunnel), \
            patch.object(native_provider,"load_pinned",side_effect=fixture_loader):
        approved = interactive.plan(v, BOOT, "opencode")
        key, _, lease = interactive.launch_plan(v, BOOT, "opencode")
        require(key == approved["key"] and f"{name} / {model}" in approved["body"]
                and "guest network" in approved["network"], "Owner approval omitted provider, model or network")
        approval_key = native_provider.native_fingerprint(lease)
        ensure_refused(lambda: enter_rejected(v, BOOT, "0" * 64), "Unapproved provider was opened")
        ensure_refused(lambda: enter_rejected(v, BOOT.replace("1","0",1), approval_key), "Wrong VM boot was accepted")
        v.project["model"] = "temporary-other-model"
        require(interactive.plan(v,BOOT,"opencode")["key"] != key, "Changing model did not invalidate owner approval")
        ensure_refused(lambda: enter_rejected(v, BOOT, approval_key), "Changed model was accepted")
        v.project["model"] = model
        require(key_reads == [] and tunnels == [], "Denied approvals started Keychain or networking")

        with ExitStack() as access:
            transport = native_provider.open_native(v, BOOT, approval_key)
            initial = access.enter_context(transport)
            first_port = urlsplit(initial["baseURL"]).port
            target_base, first_cap = guest_configuration(initial,name,model,first_port)
            target = target_base + route + ("?alt=sse" if name == "gemini" else "")
            request = {"contents":[]} if name == "gemini" else {"model":model, "messages":[]}
            if name == "openai":
                request = {"model":model,"input":"approved fixture","store":True}
            require(send_request(first_port,target,name,first_cap,request) == (200,STREAM),
                    "Approved provider request did not stream its response")
            again = target + ("&key=" + first_cap if name == "gemini" else "")
            require(send_request(first_port,again,name,first_cap,request) == (200,STREAM),
                    "Same terminal capability did not survive another request")
            api_root = "/v1beta" if name == "gemini" else "/v1"
            for allowed in lease.routes:
                suffix = allowed[len(api_root):]
                if suffix == route:
                    continue
                extra_target = target_base + suffix
                if allowed.endswith(":streamGenerateContent"):
                    extra_target += "?alt=sse"
                body = {"model":model,"input":"approved fixture"} if allowed.endswith("/responses") else request
                require(send_request(first_port,extra_target,name,first_cap,body)==(200,STREAM),
                        "Another pinned generation route failed")
            wrong = target.replace("trial-model","other-model") if name == "gemini" else target
            wrong_data = request if name == "gemini" else {**request,"model":"other-model"}
            require(send_request(first_port,wrong,name,first_cap,wrong_data)[0]==403, "Wrong model reached TLS origin")
            require(send_request(first_port,target,name,"invalid-capability",request)[0]==401,
                    "Wrong capability was accepted")
            require(send_request(first_port,target,name,first_cap,request,method="GET")[0]==403,
                    "Unapproved HTTP method was accepted")
            if name in ("openai","openrouter","ollama"):
                refs = {"model":model,"input":[{"type":"item_reference","id":"other-workspace"}]}
                require(send_request(first_port,target_base+"/responses",name,first_cap,refs)[0]==403,
                        "A provider session reference crossed the terminal boundary")
                invalid = "cross-workspace item reference"
            else:
                require(send_request(first_port,target,name,first_cap,{**request,"model_id":"other-model"})[0]==403,
                        "An alternate model reference crossed the terminal boundary")
                invalid = "alternate model reference"
            require(interactive.expire_transport(SimpleNamespace(exited=False,result=None),transport,access) is transport,
                    "An actively running terminal prematurely lost its route")
            require(interactive.expire_transport(SimpleNamespace(exited=True,result={}),transport,access) is None,
                    "Exiting the guest did not revoke the transport")
            ensure_refused(lambda: send_request(first_port,target,name,first_cap,request),
                           "Capability still worked after terminal exit")

        with native_provider.open_native(v,BOOT,approval_key) as fresh:
            second_port = urlsplit(fresh["baseURL"]).port
            second_base, second_cap = guest_configuration(fresh,name,model,second_port)
            second_target = second_base+route+("?alt=sse" if name=="gemini" else "")
            require(second_cap != first_cap, "A new terminal reused the previous capability")
            require(send_request(second_port,second_target,name,first_cap,request)[0]==401,
                    "Previous capability authenticated a new terminal")
            require(send_request(second_port,second_target,name,second_cap,request)==(200,STREAM),
                    "Newly approved provider could not stream")
        ensure_refused(lambda: send_request(second_port,second_target,name,second_cap,request),
                       "Second provider listener remained open")

    calls = observed[marked:]
    expected_count=2+len(lease.routes)
    require(len(calls)==len(requested)==expected_count and key_reads==[name,name],
            "Denied calls reached upstream or the Keychain")
    require(tunnels==[("open",first_port),("closed",first_port),("open",second_port),("closed",second_port)],
            "Temporary tunnel lifecycle differed")
    paths = {prefix + route for route in lease.routes}
    require({urlsplit(call["target"]).path for call in calls} == paths, "Not every pinned route reached the TLS fixture")
    for call in calls:
        parsed = urlsplit(call["target"])
        normalized = {key.lower():value for key,value in call["headers"].items()}
        require(call["method"]=="POST" and parsed.path in paths and normalized["host"]==upstream_host,
                "Provider TLS target/path differed")
        require(normalized.get(header.lower())==auth_prefix+HOST_KEY, "Chosen Keychain credential was not substituted")
        require(not {"cookie","openai-organization","x-goog-user-project","x-forwarded-for"}.intersection(normalized),
                "Untrusted host/account header reached provider")
        require(not re.search(r"ai_cap_[a-f0-9]{48}",json.dumps(call)), "Guest capability reached provider")
        if name=="gemini":
            expected_query = [("alt","sse")] if parsed.path.endswith(":streamGenerateContent") else []
            require(parse_qsl(parsed.query)==expected_query, "Guest Gemini query token reached provider")
        if name=="openai" and parsed.path.endswith("/responses"):
            require(call["body"]["store"] is False, "OpenAI response storage was allowed")
    logs = [line for logfile in (volume/"activity").glob("*.jsonl") for line in logfile.read_text().splitlines()]
    joined="\n".join(logs)
    require(not any(secret in joined for secret in (HOST_KEY,first_cap,second_cap,"approved fixture")),
            "Provider activity leaked a credential or request text")
    events=[json.loads(line) for line in logs]
    model_events=[event for event in events if event.get("k")=="model"]
    logged_count=expected_count-(1 if name=="anthropic" else 0)
    require(len(model_events)==logged_count and all(e.get("provider")==name and e.get("status")==200 for e in model_events),
            "Pinned activity recorder mislabeled provider traffic")
    return {"provider":name,"opencode_sdk":sdk,"streamed_tls_requests":expected_count,
            "accepted_pinned_routes":len(lease.routes),"credential_replacement":True,
            "approval_unchanged_only":True,"wrong_model_rejected":True,"invalid_reference_rejected":invalid,
            "old_capability_rejected_after_exit_and_reopen":True,"activity_credential_free":True}


def enter_rejected(v, boot, key):
    with native_provider.open_native(v,boot,key):
        raise AssertionError("Mismatched approval opened the proxy")


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream",type=Path,required=True,help="Pinned local AI Vault checkout")
    parser.add_argument("--report",type=Path,help="Optional new absolute JSON report path")
    args=parser.parse_args()
    src=args.upstream.resolve(strict=True)
    if args.report:
        require(args.report.is_absolute() and args.report.resolve()==args.report and not args.report.exists(),
                "Choose a new absolute report path")
    previous_umask=os.umask(0o077)
    try:
        with tempfile.TemporaryDirectory(prefix="roam-provider-matrix-") as name:
            scratch=Path(name).resolve()
            with tls_fixture(scratch) as (port,context,observed):
                rows=[single_provider(scratch,src,provider,port,context,observed) for provider in PROFILE_CASES]
            report={"checks":rows,"providers":len(rows),"tls_fixture_requests":len(observed),
                    "test_scope":"Final OpenCode guest config branch, real pinned AI Vault proxy, synthetic loopback TLS; Keychain and SSH mocked"}
        if args.report:
            with args.report.open("x") as result:
                json.dump(report,result,indent=2)
                result.write("\n")
        print(json.dumps(report,indent=2))
    finally:
        os.umask(previous_umask)


if __name__=="__main__":
    main()
