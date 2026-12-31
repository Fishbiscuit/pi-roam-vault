"""Synthetic loopback and mocked TLS checks for the stock AI Vault provider bridge."""

from contextlib import contextmanager
from dataclasses import replace
from email.message import Message
import http.client
import json
import os
from pathlib import Path
import re
import socket
import sys
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

BACKEND = Path(__file__).resolve().parents[1] / "backend"
sys.path.insert(0, str(BACKEND))
import native_provider as provider

BOOT = "12345678-1234-1234-1234-123456789abc"
CAPABILITY = "ai_cap_" + "b" * 48
KEY = "fixture-host-key-synthetic-only"


def engine(name="openai", model="trial-model"):
    return SimpleNamespace(base="vault-base", vm="roam-123456789abcde", relay=False,
                           providers=True, agent="provider", project={"provider": name,"model": model},
                           status=lambda: {"state":"Running"}, witness=lambda: BOOT)


class StockProvider(unittest.TestCase):
    def test_empty_ca_store_uses_system_roots_and_never_disables_verification(self):
        import ssl
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.assertFalse(context.get_ca_certs())
        provider.verify_trust(context)
        self.assertTrue(context.get_ca_certs())
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        context.check_hostname = False
        with self.assertRaises(ValueError):
            provider.verify_trust(context)

    def test_plan_enrollment_is_exact_and_excludes_pilot_and_relay(self):
        for name in provider.PROFILES:
            plan = provider.native_plan(engine(name))
            self.assertEqual(plan.provider, name)
            self.assertRegex(provider.native_fingerprint(plan), r"^[a-f0-9]{64}$")
            self.assertNotEqual(provider.native_fingerprint(plan),
                                provider.native_fingerprint(provider.native_plan(engine(name,"different"))))
        for field,value in (("base","vault-pilot"),("agent","offline"),("providers",False),("relay",True)):
            v=engine()
            setattr(v,field,value)
            with self.subTest(field=field), self.assertRaises(ValueError):
                provider.native_plan(v)
        for name, model in (("unregistered","trial"),("gemini","x/y"),("openai","x/../y"),("ollama","x:foo:bar")):
            with self.subTest(name=name,model=model), self.assertRaises(ValueError):
                provider.native_plan(engine(name,model))
        self.assertEqual(provider.native_plan(engine("ollama","model:v1")).model,"model:v1")

    def test_exact_model_is_required_and_hosted_state_is_refused(self):
        plan = provider.native_plan(engine())
        route = "/openai/v1/responses"
        accepted=json.loads(provider.parse_model_body(b'{"model":"trial-model","input":"Hello"}',plan,route))
        self.assertIs(accepted["store"],False)
        for body in (
            '{"model":"another-model"}',
            '{"model":"trial-model","model":"another-model"}',
            '{"model":"trial-model","models":["another-model"]}',
            '{"model":"trial-model","previous_response_id":"resp_other"}',
            '{"model":"trial-model","input":[{"type":"item_reference","id":"item_elsewhere"}]}',
            '{"model":"trial-model","tools":[{"type":"web_search"}]}',
        ):
            with self.subTest(body=body), self.assertRaises(ValueError):
                provider.parse_model_body(body.encode(),plan,route)

    def test_cross_workspace_state_refused_on_every_route(self):
        self.assertNotIn("anthropic-beta",provider.FORWARD_HEADERS)
        for name,extra in (
            ("gemini",{"cachedContent":"fixture-cache"}),
            ("gemini",{"contents":[{"parts":[{"fileData":{"fileUri":"fixture"}}]}]}),
            ("anthropic",{"messages":[{"content":[{"source":{"type":"file","file_id":"fixture"}}]}]}),
            ("anthropic",{"container":"fixture"}),
            ("openai",{"messages":[{"file":{"file_id":"fixture"}}]}),
            ("openrouter",{"plugins":[{"id":"fixture"}]}),
            ("ollama",{"mcp_servers":[{"server_url":"fixture"}]}),
        ):
            plan=provider.native_plan(engine(name,"trial-model"))
            with self.subTest(name=name,extra=extra), self.assertRaises(ValueError):
                provider.parse_model_body(json.dumps(dict(extra,model="trial-model")).encode(),plan,plan.routes[0])

    def test_gemini_path_and_query_are_pinned(self):
        plan = provider.native_plan(engine("gemini","trial-model"))
        route = "/gemini/v1beta/models/trial-model:streamGenerateContent"
        self.assertEqual(provider.check_target(route + "?alt=sse&key=" + CAPABILITY,"POST",plan,CAPABILITY),route)
        for target in (route+"?alt=json", route+"?key=other", route+"?alt=sse&alt=sse",
                       route.replace("trial-model","unapproved"), "http://127.0.0.1"+route,
                       route+"#ignored", route.replace("streamGenerateContent","countTokens")):
            with self.subTest(target=target), self.assertRaises(ValueError):
                provider.check_target(target,"POST",plan,CAPABILITY)
        with self.assertRaises(ValueError):
            provider.check_target(route,"GET",plan,CAPABILITY)
        self.assertEqual(json.loads(provider.parse_model_body(b'{"contents":[]}',plan,route)),{"contents":[]})
        with self.assertRaises(ValueError):
            provider.parse_model_body(b'{"model":"unapproved"}', plan,route)

    def test_open_native_returns_only_guest_capability_and_binds_boot(self):
        v = engine()
        launched = []
        raw_activity = SimpleNamespace(recorder=SimpleNamespace(ready=lambda rows: launched.append(rows)))
        pinned = SimpleNamespace()

        @contextmanager
        def fake_proxy(module, plan, spec, key, cap, activity):
            self.assertIs(module,pinned)
            self.assertEqual(key,KEY)
            self.assertRegex(cap,"^ai_cap_[a-f0-9]{48}$")
            yield 54321

        @contextmanager
        def fake_tunnel(exact, port):
            self.assertIs(exact,v)
            self.assertEqual(port,54321)
            yield

        @contextmanager
        def fake_activity(exact):
            self.assertIs(exact,v)
            yield raw_activity

        key=provider.native_fingerprint(provider.native_plan(v))
        with patch.multiple(provider, load_pinned=lambda *_: pinned, checked_spec=lambda *_: object(),
                            load_owner_key=lambda *_: KEY, record_activity=fake_activity,
                            native_proxy=fake_proxy, reverse_tunnel=fake_tunnel):
            with provider.open_native(v,BOOT,key) as config:
                self.assertEqual(set(config),{"provider","model","baseURL","capability"})
                self.assertEqual(config["baseURL"],"http://127.0.0.1:54321/openai/v1")
                self.assertNotIn(KEY,json.dumps(config))
            self.assertEqual(launched,[["openai"]])
            for boot, fingerprint in ((BOOT,"0"*64),("0"+BOOT[1:],key)):
                with self.assertRaises(ValueError):
                    with provider.open_native(v,boot,fingerprint):
                        self.fail("Inexact approval launched a provider")

    def test_credential_loader_uses_roman_keychain_loader_without_env_overrides(self):
        env_before = dict(os.environ)
        owner = SimpleNamespace(pw_name="trialowner", pw_uid=501, pw_dir="/private/local-owner")
        spec = SimpleNamespace(env_var="ANTHROPIC_API_KEY")
        module=SimpleNamespace(os=os,subprocess=provider.subprocess)

        def roman(name):
            self.assertEqual(name,spec.env_var)
            self.assertEqual(module.os.environ,{"USER":"trialowner"})
            return module.subprocess.run(
                ["/usr/bin/security","find-generic-password","-a",module.os.environ["USER"],
                 "-s","ai-sandbox:"+name,"-w"], timeout=5,
            ).stdout

        module.load_keychain_secret=roman
        with patch.object(provider.pwd,"getpwuid", return_value=owner):
            with patch.object(provider.subprocess,"run",return_value=SimpleNamespace(stdout=KEY)) as child:
                self.assertEqual(provider.load_owner_key(module,spec),KEY)
            self.assertEqual(child.call_args.kwargs["env"]["HOME"],owner.pw_dir)
            self.assertEqual(child.call_args.args[0][-2:],[ "ai-sandbox:ANTHROPIC_API_KEY","-w"])
        self.assertIs(module.os,os)
        self.assertEqual(os.environ,env_before)


class PinnedProvider(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path=os.getenv("AI_VAULT_TEST_UPSTREAM")
        if not path:
            raise unittest.SkipTest("Set AI_VAULT_TEST_UPSTREAM to the pinned local checkout")
        v=SimpleNamespace(src=Path(path).resolve(),c={"pins":{"bin/ai-proxy":provider.PROXY_PIN}})
        cls.upstream=provider.load_pinned(v,"bin/ai-proxy",provider.PROXY_PIN)

    def test_all_five_stock_specs_match_exact_pins(self):
        for name in provider.PROFILES:
            plan=provider.native_plan(engine(name))
            spec=provider.checked_spec(self.upstream,plan)
            self.assertEqual(spec.name,name)
            self.assertEqual(len(spec.allowed_routes),len(plan.routes))
            self.assertTrue(spec.use_tls)
        plan=provider.native_plan(engine())
        spec=self.upstream.PROVIDERS["openai"]
        altered=SimpleNamespace(PROVIDERS={"openai":replace(spec,upstream_host="fixture.invalid")})
        with self.assertRaises(ValueError):
            provider.checked_spec(altered,plan)

    def test_real_upstream_proxy_only_forwards_exact_model_and_injects_key(self):
        calls=[]
        activity_log=[]

        class Remote:
            status=200
            reason="OK"
            headers=Message()
            def getheaders(self):
                return [("Content-Length","2")]
            def read(self,_):
                if hasattr(self,"consumed"):return b""
                self.consumed=True
                return b"{}"

        class TLS:
            def __init__(self,host,port,**_):
                self.host=host
                self.port=port
            def request(self,method,path,body,headers):
                calls.append((self.host,self.port,method,path,json.loads(body),headers))
            def getresponse(self):
                return Remote()
            def close(self):
                pass

        raw=SimpleNamespace(observe=lambda kind,**data: activity_log.append((kind,data)),
                            blocked=lambda kind: activity_log.append(("blocked",kind)))
        plan=provider.native_plan(engine())
        spec=provider.checked_spec(self.upstream,plan)
        def call(port,path,body,token=CAPABILITY):
            conn=http.client.HTTPConnection("127.0.0.1",port,timeout=3)
            try:
                conn.request("POST",path,body=body,headers={"Authorization":"Bearer "+token,
                    "Content-Type":"application/json","OpenAI-Organization":"foreign-org"})
                res=conn.getresponse()
                return res.status,res.read()
            finally:
                conn.close()

        with patch.object(self.upstream.http.client,"HTTPSConnection",TLS):
            with provider.native_proxy(self.upstream,plan,spec,KEY,CAPABILITY,provider.Activity(raw,"openai")) as port:
                route="/openai/v1/responses"
                self.assertEqual(call(port,route,b'{"model":"trial-model","input":"fixture"}'),(200,b"{}"))
                self.assertEqual(call(port,route,b'{"model":"wrong"}')[0],403)
                self.assertEqual(call(port,"/anthropic/v1/messages",b'{"model":"trial-model"}')[0],403)
                self.assertEqual(call(port,route,b'{"model":"trial-model"}',token="wrong")[0],401)
        self.assertEqual(len(calls),1)
        host, port, method, path, payload, headers=calls[0]
        self.assertEqual((host,port,method,path),("api.openai.com",443,"POST","/v1/responses"))
        self.assertIs(payload["store"],False)
        self.assertEqual(headers["Authorization"],"Bearer "+KEY)
        self.assertNotIn("OpenAI-Organization",headers)
        self.assertNotIn(KEY,str(activity_log))
        self.assertEqual([data["provider"] for kind,data in activity_log if kind=="model"],["openai"])

    def test_scope_exit_disconnects_an_accepted_idle_client(self):
        started = threading.Event()
        client = None
        plan = provider.native_plan(engine())
        spec = provider.checked_spec(self.upstream, plan)
        class Observed(provider.guarded_handler(self.upstream, plan, CAPABILITY)):
            def handle(self):
                started.set()
                super().handle()

        with patch.object(provider, "guarded_handler", return_value=Observed):
            try:
                with provider.native_proxy(self.upstream, plan, spec, KEY, CAPABILITY, None) as port:
                    client = socket.create_connection(("127.0.0.1", port), timeout=3)
                    self.assertTrue(started.wait(3))
                self.assertEqual(client.recv(1), b"")
                with self.assertRaises(ConnectionRefusedError):
                    socket.create_connection(("127.0.0.1", port), timeout=3)
            finally:
                if client is not None:
                    client.close()


if __name__=="__main__":
    unittest.main()
