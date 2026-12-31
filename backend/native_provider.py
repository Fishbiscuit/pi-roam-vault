"""OpenCode access to one enrolled stock AI Vault provider via a scoped, host-only proxy."""

from contextlib import contextmanager
from dataclasses import dataclass, replace
import hashlib
import json
import os
import pwd
import re
import secrets
import socket
import ssl
import subprocess
import threading
import time
import types
from urllib.parse import parse_qsl, urlsplit

from relay import BOOT_ID, LOOPBACK, PROXY_PIN, VM_NAME, load_pinned, record_activity, require, reverse_tunnel


# Each route is a subset of Roman's pinned stock routes, including the subset of
# the Gemini route for this exact model. Do not derive a hostname from a client.
PROFILES = {
    "openai": ("OPENAI_API_KEY", "api.openai.com", "", "Authorization", "Bearer ", "/openai/v1",
               ("/v1/responses", "/v1/chat/completions")),
    "anthropic": ("ANTHROPIC_API_KEY", "api.anthropic.com", "", "x-api-key", "", "/anthropic",
                  ("/v1/messages", "/v1/messages/count_tokens")),
    "gemini": ("GEMINI_API_KEY", "generativelanguage.googleapis.com", "", "x-goog-api-key", "", "/gemini/v1beta", ()),
    "openrouter": ("OPENROUTER_API_KEY", "openrouter.ai", "/api", "Authorization", "Bearer ", "/openrouter/v1",
                   ("/v1/chat/completions", "/v1/responses")),
    "ollama": ("OLLAMA_API_KEY", "ollama.com", "", "Authorization", "Bearer ", "/ollama/v1",
               ("/v1/chat/completions", "/v1/responses", "/v1/messages")),
}
MODEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,119}")
OLLAMA_MODEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]*(?::[A-Za-z0-9][A-Za-z0-9._-]*)?")
GEMINI_MODEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,119}")
MAX_REQUEST = 8 * 1024 * 1024
FORWARD_HEADERS = {
    "authorization", "x-api-key", "x-goog-api-key", "content-length", "content-type",
    "accept", "accept-encoding", "anthropic-version",
}
CROSS_WORKSPACE_IDS = {
    "previousresponseid", "conversation", "conversationid", "itemreference", "fileid",
    "vectorstoreid", "vectorstoreids", "computertoolcalloutput", "cachedcontent", "container",
    "containerid", "filedata", "fileuri", "inputfile", "fileurl", "attachment", "attachments",
    "plugins", "mcpservers", "connectorid", "remotemcpserver", "remotefile", "skillid",
    "toolresources", "websearchoptions", "serverurl", "preset", "promptid", "datasources",
}


@dataclass(frozen=True)
class NativePlan:
    provider: str
    model: str
    base_path: str
    routes: tuple


def native_plan(v):
    require(v.providers is True and v.agent == "provider" and v.relay is False and v.base == "vault-base"
            and VM_NAME.fullmatch(v.vm), "A stock provider must be explicitly enrolled")
    provider, model = v.project.get("provider"), v.project.get("model")
    require(type(provider) is str and provider in PROFILES and type(model) is str and len(model) <= 120,
            "Unsupported native provider or model")
    rule = GEMINI_MODEL if provider == "gemini" else OLLAMA_MODEL if provider == "ollama" else MODEL
    require(rule.fullmatch(model) and not any(part in (".", "..", "") for part in model.split("/")),
            "The enrolled model identifier has an unsupported format")
    _, _, _, _, _, base_path, routes = PROFILES[provider]
    if provider == "gemini":
        prefix = f"/v1beta/models/{model}:"
        routes = (prefix + "generateContent", prefix + "streamGenerateContent")
    return NativePlan(provider, model, base_path, routes)


def native_fingerprint(plan):
    data = json.dumps([PROXY_PIN, plan.provider, plan.model, plan.base_path, plan.routes], separators=(",", ":")).encode()
    return hashlib.sha256(data).hexdigest()


def checked_spec(module, plan):
    env, host, prefix, header, auth_prefix, _, _ = PROFILES[plan.provider]
    spec = module.PROVIDERS[plan.provider]
    require((spec.name, spec.env_var, spec.upstream_host, spec.upstream_port, spec.use_tls,
             spec.path_prefix, spec.auth_header, spec.auth_prefix, spec.basic_user, spec.key_command)
            == (plan.provider, env, host, 443, True, prefix, header, auth_prefix, "", ()),
            "Pinned provider identity or credential origin changed")
    require(all(any(method == "POST" and regex.fullmatch(route) for method, regex in spec.allowed_routes)
                for route in plan.routes), "Native provider route is not in the upstream allowlist")
    return replace(spec, allowed_routes=tuple(("POST", re.compile(re.escape(route))) for route in plan.routes))


def load_owner_key(module, spec):
    """Call Roman's pinned Keychain loader for just the current Mac account."""
    owner = pwd.getpwuid(os.getuid())
    require(owner.pw_uid != 0 and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}", owner.pw_name),
            "Cannot identify the local macOS Keychain owner")
    expected = ["/usr/bin/security", "find-generic-password", "-a", owner.pw_name,
                "-s", "ai-sandbox:" + spec.env_var, "-w"]

    def security(command, *args, **kwargs):
        require(command == expected and not args and "env" not in kwargs,
                "Provider credential command changed")
        return subprocess.run(command, **kwargs, env={
            "PATH": "/usr/bin:/bin", "HOME": owner.pw_dir, "USER": owner.pw_name, "LOGNAME": owner.pw_name,
        })

    # The dynamically loaded module is private to this invocation. Suppressing
    # env overrides here leaves the real process environment untouched.
    original_os, original_subprocess = module.os, module.subprocess
    module.os = types.SimpleNamespace(environ={"USER": owner.pw_name})
    module.subprocess = types.SimpleNamespace(run=security, PIPE=subprocess.PIPE, DEVNULL=subprocess.DEVNULL)
    try:
        value = module.load_keychain_secret(spec.env_var)
    finally:
        module.os, module.subprocess = original_os, original_subprocess
    require(type(value) is str and re.fullmatch(r"[!-~]{1,1000}", value),
            "Selected provider has no usable AI Vault Keychain credential")
    return value


def parse_model_body(raw, plan, path):
    def unique(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs), "Duplicate JSON field")
        return result

    def reject_constant(_):
        raise ValueError("Non-JSON constant")

    require(0 < len(raw) <= MAX_REQUEST, "Provider request exceeds its limit")
    body = json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=reject_constant)
    require(type(body) is dict, "Provider request must be a JSON object")
    require(not {"models", "route", "model_id", "modelId", "fallbacks"}.intersection(body),
            "Alternate model selection denied")
    if plan.provider == "gemini":
        require("model" not in body or body["model"] in (plan.model, "models/" + plan.model),
                "Provider model differs")
    else:
        require(body.get("model") == plan.model, "Provider model differs")
    def normalized(name):
        return re.sub("[^a-z0-9]", "", name.lower())
    require("prompt" not in body, "Stored prompts denied")
    todo = [body]
    while todo:
        value = todo.pop()
        if type(value) is list:
            todo.extend(value)
        elif type(value) is dict:
            blocked = CROSS_WORKSPACE_IDS.intersection(normalized(name) for name in value)
            kind = value.get("type")
            require(not blocked and not (isinstance(kind,str) and normalized(kind) in CROSS_WORKSPACE_IDS | {"file"}),
                    "Cross-workspace provider state denied")
            todo.extend(value.values())
    if plan.provider == "openai":
        body["store"] = False
    # The guest runs its local tools. Provider-hosted MCP, browser and shell
    # tools have a distinct data boundary and are not granted by this lease.
    tools = body.get("tools", [])
    require(type(tools) is list, "Tools must be a JSON list")
    for item in tools:
        require(type(item) is dict, "Invalid tool declaration")
        if plan.provider == "gemini":
            require(set(item) in ({"functionDeclarations"}, {"function_declarations"}),
                    "Hosted provider tools denied")
        elif path.endswith("/messages") or path.endswith("/messages/count_tokens"):
            require(item.get("type") in (None, "custom") and type(item.get("name")) is str
                    and type(item.get("input_schema")) is dict, "Hosted provider tools denied")
        else:
            require(item.get("type") in ("function", "custom"), "Hosted provider tools denied")
    return json.dumps(body, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()


def check_target(target, method, plan, capability):
    parsed = urlsplit(target)
    require(target.startswith("/") and not target.startswith("//") and not parsed.scheme
            and not parsed.netloc and not parsed.fragment, "Invalid provider request target")
    require(method == "POST" and parsed.path in {"/" + plan.provider + route for route in plan.routes},
            "Provider route differs from the approved plan")
    query = parse_qsl(parsed.query, keep_blank_values=True, strict_parsing=True, max_num_fields=2) if parsed.query else []
    keys = set()
    for name, value in query:
        require(plan.provider == "gemini" and name not in keys
                and ((name == "alt" and value == "sse" and parsed.path.endswith(":streamGenerateContent"))
                     or (name == "key" and secrets.compare_digest(value.encode(), capability.encode()))),
                "Unsupported provider query parameter")
        keys.add(name)
    return parsed.path


def guarded_handler(module, plan, capability):
    class Guard(module.ProxyHandler):
        def _forward(self, method):
            try:
                self.checked_target = check_target(self.path, method, plan, capability)
                lengths = self.headers.get_all("content-length", [])
                content = self.headers.get_all("content-type", [])
                require(len(lengths) == 1 and re.fullmatch(r"[0-9]{1,8}", lengths[0])
                        and 0 < int(lengths[0]) <= MAX_REQUEST and not self.headers.get("transfer-encoding"),
                        "Expected a bounded JSON request")
                require(len(content) == 1 and content[0].split(";")[0].strip().lower() == "application/json"
                        and not self.headers.get("content-encoding"), "Expected an uncompressed JSON request")
                for header in list(self.headers.keys()):
                    if header.lower() not in FORWARD_HEADERS:
                        del self.headers[header]
            except (ValueError, UnicodeError):
                raise module.RequestRejected(403, "route_not_allowed") from None
            return super()._forward(method)

        def _read_request_body(self):
            body = super()._read_request_body()
            try:
                return parse_model_body(body, plan, self.checked_target)
            except (ValueError, TypeError, RecursionError, UnicodeError):
                raise module.RequestRejected(403, "route_not_allowed") from None

    return Guard


class Timing:
    def __init__(self, activity, provider):
        self.activity = activity
        self.provider = provider
        self.start = time.monotonic()
        self.completed = False

    def response(self, status, _headers):
        if not self.completed:
            self.completed = True
            self.activity.observe("model", provider=self.provider, status=status if type(status) is int else 502,
                                  ms=min(86_400_000, int((time.monotonic() - self.start) * 1000)))

    def feed(self, _body):
        pass

    def finish(self):
        self.response(502, None)


class Activity:
    def __init__(self, raw, provider):
        self.raw = raw
        self.provider = provider

    def ready(self):
        self.raw.recorder.ready([self.provider])

    def blocked(self, reason, _method="", _path=""):
        self.raw.blocked(reason)

    def exchange(self, _provider, _headers, _body):
        return Timing(self.raw, self.provider)


def verify_trust(context):
    # Standalone Python on macOS can ship without a configured root store.
    if not context.get_ca_certs():
        context.load_verify_locations(cafile="/etc/ssl/cert.pem")
    require(context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED
            and bool(context.get_ca_certs()), "Missing trusted system TLS roots")


@contextmanager
def native_proxy(module, plan, spec, key, capability, activity):
    class ScopedServer(module.ProxyServer):
        def __init__(self):
            self.clients = set()
            self.client_lock = threading.Lock()
            self.closing = False
            super().__init__((LOOPBACK, 0), capability, {plan.provider: spec},
                             {plan.provider: key}, {}, [], activity=activity)
            self.RequestHandlerClass = guarded_handler(module, plan, capability)

        def process_request_thread(self, request, client_address):
            with self.client_lock:
                if self.closing:
                    self.shutdown_request(request)
                    self._slots.release()
                    return
                self.clients.add(request)
            try:
                super().process_request_thread(request, client_address)
            finally:
                with self.client_lock:
                    self.clients.discard(request)

        def close_clients(self):
            with self.client_lock:
                self.closing = True
                active = tuple(self.clients)
            for request in active:
                try:
                    request.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    with ScopedServer() as server:
        verify_trust(server.ssl_context)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1},
                                  daemon=True, name="roam-vault-native-provider")
        thread.start()
        try:
            yield server.server_port
        finally:
            server.close_clients()
            server.shutdown()
            thread.join()


@contextmanager
def open_native(v, boot, approved):
    require(type(boot) is str and BOOT_ID.fullmatch(boot) and v.status()["state"] == "Running"
            and v.witness() == boot, "Selected VM or boot changed")
    plan = native_plan(v)
    require(native_fingerprint(plan) == approved, "Native provider plan changed after approval")
    module = load_pinned(v, "bin/ai-proxy", PROXY_PIN)
    spec = checked_spec(module, plan)
    key = load_owner_key(module, spec)
    capability = "ai_cap_" + secrets.token_hex(24)
    with record_activity(v) as raw:
        activity = Activity(raw, plan.provider)
        with native_proxy(module, plan, spec, key, capability, activity) as port, reverse_tunnel(v, port):
            require(v.status()["state"] == "Running" and v.witness() == boot and native_plan(v) == plan,
                    "Selected VM or native provider changed before launch")
            activity.ready()
            yield {"provider": plan.provider, "model": plan.model,
                   "baseURL": f"http://{LOOPBACK}:{port}{plan.base_path}", "capability": capability}
