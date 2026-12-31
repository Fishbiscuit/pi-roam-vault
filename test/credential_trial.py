"""Test pinned AI Vault credential handoff and authorization using synthetic data and loopback only."""

from argparse import ArgumentParser
from contextlib import ExitStack
from hashlib import sha256
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread
import json
import os
import secrets
import selectors
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "profiles"))
from profile_backend import Profiles, digest, read, save, validate_profile
from credential_sources import binary_digest

GITHUB_VALUE = "roam-fixture-manager-value"
SERVICE_VALUE = "roam-fixture-keychain-value"
ACCOUNT = "roam-test-account"
LOOKUP = ["/usr/bin/security", "find-generic-password", "-a", ACCOUNT,
          "-s", "ai-sandbox:AI_VAULT_SERVICE_CATALOG", "-w"]
MANAGER_FIELD = "op://Fixture/Repository/token"

FIXTURE_MANAGER = r'''
#include <stdio.h>
#include <string.h>
int main(int argc, char *argv[]) {
  if (argc != 3 || strcmp(argv[1], "read") || strcmp(argv[2], "op://Fixture/Repository/token"))
    return 77;
  return puts("roam-fixture-manager-value") < 0 ? 78 : 0;
}
'''

# The Keychain call is intercepted at its process boundary in this test only.
# Any unexpected subprocess or non-loopback connection is refused by the test.
BOUNDARY = r'''
import http.client
import json
import os
import pathlib
import runpy
import subprocess
import sys
import types

upstream, port, fixture_manager, marker = sys.argv[1:5]
sys.path.insert(0, str(pathlib.Path(upstream).parent))
sys.argv = [upstream, *sys.argv[5:]]
mod = runpy.run_path(upstream)
g = mod["main"].__globals__
expected_keychain = ["/usr/bin/security", "find-generic-password", "-a", "roam-test-account",
                     "-s", "ai-sandbox:AI_VAULT_SERVICE_CATALOG", "-w"]
def run(args, **kwargs):
    if list(args) == expected_keychain:
        assert kwargs["timeout"] == 5 and kwargs["text"] is True
        assert kwargs["stdout"] == subprocess.PIPE and kwargs["stderr"] == subprocess.DEVNULL
        with open(marker, "a", encoding="utf-8") as evidence:
            evidence.write("synthetic_keychain_lookup_matches_upstream_contract\n")
        return subprocess.CompletedProcess(args, 0, "roam-fixture-keychain-value\n", None)
    if list(args) == [fixture_manager, "read", "op://Fixture/Repository/token"]:
        assert kwargs["cwd"] == os.environ["HOME"] and kwargs["stdout"] == subprocess.PIPE
        return subprocess.run(args, **kwargs)
    raise AssertionError("Unexpected credential subprocess")

def loopback(host, requested_port, *args, **kwargs):
    assert host == "127.0.0.1" and int(requested_port) == int(port)
    return http.client.HTTPConnection(host, requested_port, *args, **kwargs)

def no_tls(*args, **kwargs):
    raise AssertionError("External HTTPS is outside the trial")

g["subprocess"] = types.SimpleNamespace(run=run, PIPE=subprocess.PIPE, DEVNULL=subprocess.DEVNULL,
                                       TimeoutExpired=subprocess.TimeoutExpired)
g["http"] = types.SimpleNamespace(client=types.SimpleNamespace(HTTPConnection=loopback, HTTPSConnection=no_tls))
sys.exit(mod["main"]())
'''


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def build_manager(root, env):
    tools = root / "tools"
    tools.mkdir(mode=0o700)
    source = tools / "fixture.c"
    source.write_text(FIXTURE_MANAGER)
    program = tools / "op"
    subprocess.run(["/usr/bin/clang", "-x", "c", "-std=c11", "-Wall", "-Werror",
                    "-o", program, source], env=env, cwd=root, stdout=subprocess.PIPE,
                   stderr=subprocess.PIPE, timeout=30, check=True)
    return program


def bind_rules(root, upstream, manager, env):
    path = root / "config"
    path.mkdir(mode=0o700)
    host = Profiles(path)
    host.volume = root / "unused-volume"
    host.upstream = upstream
    host.home = Path(env["HOME"])
    host.env = dict(env, PATH=str(manager.parent) + ":" + env["PATH"])
    host.services = path / "definition.json"
    save(host.services, {
        "github": {"key_command": ["op", "read", MANAGER_FIELD]},
        "catalog": {"url": "https://catalog.invalid/v1", "allow": ["GET /items/*"],
                    "header": "X-Fixture-Key"},
    })
    item = validate_profile("credential-trial", {
        "mode": "live", "source": str(root / "unused-disposable-project"),
        "argv": ["/usr/bin/python3", "-V"], "services": ["catalog"],
        "github": "fixture-owner/fixture-project",
        "managerPins": {"op": binary_digest(manager)},
    })
    projected, scope = host._proxy_rules(item, enrollment=True)
    summary = "\n".join(scope)
    require(MANAGER_FIELD not in summary and str(manager) not in summary, "Review exposed private command arguments")
    require("1Password" in summary and "macOS Keychain" in summary, "Review omitted credential source")
    require("fixture-owner/fixture-project" in summary and "https://catalog.invalid/v1" in summary,
            "Review omitted permitted destination")
    return projected


class FixtureServer(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        auth = self.headers.get("Authorization")
        custom = self.headers.get("X-Fixture-Key")
        hop_headers_clear = not any(self.headers.get(name) for name in (
            "Expect", "X-Fixture-Hop-One", "X-Fixture-Hop-Two",
        ))
        self.server.observed.append((self.path, auth == "Bearer " + GITHUB_VALUE,
                                     custom == SERVICE_VALUE, auth is None, custom is None, hop_headers_clear))
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"authorized-fixture-route")


def start_proxy(stack, argv, env, cwd, wire):
    proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            cwd=cwd, env=env)
    def close():
        if proc.poll() is None:
            proc.terminate()
        try:
            proc.wait(timeout=7)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=4)
        proc.stdout.close()
        proc.stderr.close()
    stack.callback(close)
    proc.stdin.write(wire)
    proc.stdin.close()
    with selectors.DefaultSelector() as selector:
        selector.register(proc.stdout, selectors.EVENT_READ)
        require(selector.select(10), "Local proxy did not start")
        ready = json.loads(proc.stdout.readline())
    return ready


def run_trial(upstream):
    for name, expected in read(ROOT / "upstream.json").items():
        require(digest((upstream / name).read_bytes()) == expected, "Pinned AI Vault files differ")
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="roam-credential-trial-"))).resolve()
        home = root / "home"
        home.mkdir(mode=0o700)
        env = {
            "HOME": str(home), "USER": ACCOUNT, "PATH": str(Path(sys.executable).parent) + ":/usr/bin:/bin",
            "TMPDIR": str(root), "LANG": "en_US.UTF-8",
        }
        manager = build_manager(root, env)
        rules = bind_rules(root, upstream, manager, env)
        rule_path = root / "proxy.json"
        save(rule_path, rules)
        token = "ai_cap_" + secrets.token_hex(24)
        env = dict(env, AI_PROXY_CAP_TOKEN=token, AI_VAULT_SERVICES=str(rule_path))
        witness = root / "keychain-witness.txt"
        activity = root / "activity.jsonl"
        activity.touch(mode=0o600)
        server = stack.enter_context(HTTPServer(("127.0.0.1", 0), FixtureServer))
        server.observed = []
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        def close_server():
            server.shutdown()
            worker.join()
        stack.callback(close_server)
        override = "http://127.0.0.1:" + str(server.server_port)
        common = [sys.executable, "-I", "-B", "-c", BOUNDARY, str(upstream / "bin/ai-proxy"),
                  str(server.server_port), str(manager), str(witness), "--no-ai-keys",
                  "--github", "fixture-owner/fixture-project", "--service", "catalog"]
        wire = subprocess.run(common + ["--print-service-keys"], env=env, cwd=root, capture_output=True,
                              check=True, timeout=15).stdout
        require(json.loads(wire) == {"github": GITHUB_VALUE, "catalog": SERVICE_VALUE},
                "Credential handoff did not match")
        proxy = common + ["--keys-stdin", "--bind", "127.0.0.1", "--port", "0",
                          "--activity-file", str(activity), "--upstream-override", "github=" + override,
                          "--upstream-override", "catalog=" + override]
        for invalid in ([], {"github": GITHUB_VALUE}, {"github": GITHUB_VALUE, "catalog": 12}):
            result = subprocess.run(proxy, input=json.dumps(invalid).encode(), env=env, cwd=root,
                                    capture_output=True, timeout=8)
            require(result.returncode == 1 and not result.stdout and b"--keys-stdin" in result.stderr,
                    "Invalid credential handoff was not rejected before relay startup")
            require(GITHUB_VALUE.encode() not in result.stderr, "Invalid credential handoff exposed a value")
        ready = start_proxy(stack, proxy, env, root, wire)
        require(ready["host"] == "127.0.0.1" and ready["providers"] == ["catalog", "github"],
                "Unexpected proxy scope")
        checks = [
            ("GET", "/github/issues?state=open", token, 200),
            ("GET", "/github/issues/12/comments", token, 200),
            ("POST", "/github/issues", token, 403),
            ("GET", "/github/repos/other/repo/issues", token, 403),
            ("GET", "/catalog/items/notes", token, 200),
            ("GET", "/catalog/private", token, 403),
            ("GET", "/other/items/notes", token, 403),
            ("GET", "/catalog/items/notes", "incorrect-capability", 401),
            ("GET", "/catalog/items/notes;format=json", token, 403),
            ("GET", "/catalog/items/notes%3Fformat=json", token, 403),
        ]
        for method, path, capability, code in checks:
            conn = HTTPConnection("127.0.0.1", ready["port"], timeout=4)
            try:
                conn.putrequest(method, path)
                conn.putheader("Authorization", "Bearer " + capability)
                conn.putheader("X-Fixture-Key", "incorrect-client-header")
                conn.putheader("Connection", "X-Fixture-Hop-One")
                conn.putheader("Connection", "X-Fixture-Hop-Two")
                conn.putheader("X-Fixture-Hop-One", "local-only")
                conn.putheader("X-Fixture-Hop-Two", "local-only")
                conn.putheader("Expect", "100-continue")
                if method == "POST":
                    conn.putheader("Content-Length", "0")
                conn.endheaders()
                reply = conn.getresponse()
                body = reply.read()
                require(reply.status == code, f"Unexpected status for {method} {path}")
                require(not any(value.encode() in body for value in (GITHUB_VALUE, SERVICE_VALUE, token)),
                        "Proxy response returned a credential")
            finally:
                conn.close()
        require(server.observed == [
            ("/repos/fixture-owner/fixture-project/issues?state=open", True, False, False, False, True),
            ("/repos/fixture-owner/fixture-project/issues/12/comments", True, False, False, False, True),
            ("/v1/items/notes", False, True, True, False, True),
        ], "Forwarded routes or credential headers differed")
        require(witness.read_text().splitlines() == ["synthetic_keychain_lookup_matches_upstream_contract"],
                "The Keychain boundary was not exercised exactly once")
        logfile = activity.read_text()
        require(not any(value in logfile for value in (GITHUB_VALUE, SERVICE_VALUE, token)),
                "Upstream activity logged a credential")
        events = [json.loads(line) for line in logfile.splitlines()]
        require(sum(e["k"] == "blocked" for e in events) == 7, "The denial counters differed")
        require(sum(e["k"] == "api" for e in events) == 3, "The authorized counters differed")
    return {
        "proxy": "pinned upstream",
        "scope": "loopback only",
        "gitHub": "read-only routes of one fixture repository",
        "keychain": "exact security subprocess invocation with synthetic reply",
        "passwordManager": "digest-pinned native synthetic op command",
        "allowed": 3, "blocked": 7, "invalidCredentialHandoffs": 3, "filteredHopHeaders": True,
        "credentialsInProxyOutputOrActivity": False,
        "ownerKeychainAccess": False,
        "credentialSourcesOrAccountsInstalled": False,
    }


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", required=True, type=lambda p: Path(p).resolve(strict=True))
    args = parser.parse_args()
    os.umask(0o077)
    print(json.dumps(run_trial(args.upstream), indent=2))
