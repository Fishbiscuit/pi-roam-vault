"""Stock Keychain inventory tests using synthetic statuses and no Keychain writes."""

import ast
import ctypes
import hashlib
import os
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

BACKEND = Path(__file__).resolve().parents[1] / "backend"
sys.path.insert(0, str(BACKEND))
import key_status


def vault(base="vault-base", pin=key_status.ACTIONS_PIN):
    return SimpleNamespace(base=base,c={"desktop":{"bin/ai_vault_actions.py":pin}})


class MetadataTest(unittest.TestCase):
    def test_lookup_never_retrieves_value_length_or_reference(self):
        lookup = object.__new__(key_status.MetadataLookup)
        switches = []
        queries = []

        def read_interaction(pointer):
            ctypes.cast(pointer,ctypes.POINTER(ctypes.c_ubyte))[0] = 1
            return 0

        def check_item(search_list, service_len, service, owner_len, owner, size_ref, value_ref, item_ref):
            self.assertIsNone(search_list)
            self.assertEqual(service_len,len(service))
            self.assertEqual(owner_len,len(owner))
            self.assertEqual(owner,b"fixture-local-owner")
            self.assertEqual((size_ref,value_ref,item_ref),(None,None,None))
            queries.append(service)
            return {b"known":0,b"missing":-25300,b"locked":-25308,b"failure":-25291}[service]

        lookup.get_interaction=read_interaction
        lookup.set_interaction=lambda state: switches.append(state) or 0
        lookup.find=check_item
        self.assertEqual(lookup.statuses("fixture-local-owner",("known","missing","locked","failure")),
                         {"known":True,"missing":False,"locked":None,"failure":None})
        self.assertEqual(switches,[0,1])
        self.assertEqual(queries,[b"known",b"missing",b"locked",b"failure"])

    def test_status_unavailable_without_no_dialog_guarantee(self):
        lookup=object.__new__(key_status.MetadataLookup)
        lookup.get_interaction=lambda _: 0
        lookup.set_interaction=lambda _: -25308
        lookup.find=lambda *_: self.fail("Searched while user interaction was not suppressed")
        self.assertEqual(lookup.statuses("fixture",("service",)),{"service":None})

    def test_restore_error_marked_unavailable(self):
        lookup=object.__new__(key_status.MetadataLookup)
        def old_flag(pointer):
            ctypes.cast(pointer,ctypes.POINTER(ctypes.c_ubyte))[0] = 1
            return 0
        lookup.get_interaction=old_flag
        lookup.set_interaction=lambda state: 0 if state==0 else -25308
        lookup.find=lambda *_: 0
        self.assertEqual(lookup.statuses("fixture",("service",)),{"service":None})

    def test_owner_only_six_service_ids_and_output_labels(self):
        calls=[]
        owner=SimpleNamespace(pw_uid=501,pw_name="fixture-owner")
        def statuses(account, services):
            calls.append((account,services))
            return {service: {"ai-sandbox:OPENAI_API_KEY":True,
                              "ai-sandbox:GEMINI_API_KEY":False}.get(service) for service in services}
        authorized=vault()
        with patch.object(key_status.sys,"platform","darwin"), patch.object(key_status.pwd,"getpwuid",return_value=owner), \
                patch.object(key_status,"MetadataLookup",return_value=SimpleNamespace(statuses=statuses)):
            self.assertEqual(key_status.inventory(authorized), "\n".join((
                "Anthropic · Unavailable","OpenAI · Configured","Gemini · Missing",
                "OpenRouter · Unavailable","Ollama Cloud · Unavailable","GitHub · Unavailable",
            )))
            self.assertIs(key_status.present(authorized,"openai"),True)
            self.assertIs(key_status.present(authorized,"gemini"),False)
            self.assertIsNone(key_status.present(authorized,"github"))
            for target in ("custom","ai-sandbox:AI_VAULT_SERVICE_GITHUB","../../service",None):
                with self.subTest(target=target), self.assertRaises(ValueError):
                    key_status.present(authorized,target)
            with self.assertRaises(ValueError):
                key_status.inventory(vault(base="vault-pilot"))
            with self.assertRaises(ValueError):
                key_status.inventory(vault(pin="wrong"))
        self.assertEqual(calls,[("fixture-owner",(
            "ai-sandbox:ANTHROPIC_API_KEY","ai-sandbox:OPENAI_API_KEY","ai-sandbox:GEMINI_API_KEY",
            "ai-sandbox:OPENROUTER_API_KEY","ai-sandbox:OLLAMA_API_KEY","ai-sandbox:AI_VAULT_SERVICE_GITHUB",
        )),("fixture-owner",("ai-sandbox:OPENAI_API_KEY",)),("fixture-owner",("ai-sandbox:GEMINI_API_KEY",)),
            ("fixture-owner",("ai-sandbox:AI_VAULT_SERVICE_GITHUB",))])

    def test_unavailable_platform_and_framework_never_claim_missing(self):
        with patch.object(key_status.sys,"platform","linux"):
            self.assertIsNone(key_status.present(vault(),"github"))
            self.assertEqual(key_status.inventory(vault()).count("Unavailable"),6)
        owner=SimpleNamespace(pw_uid=501,pw_name="fixture-owner")
        with patch.object(key_status.sys,"platform","darwin"), patch.object(key_status.pwd,"getpwuid",return_value=owner), \
                patch.object(key_status,"MetadataLookup",side_effect=OSError("framework fixture unavailable")):
            self.assertIsNone(key_status.present(vault(),"github"))
            self.assertEqual(key_status.inventory(vault()).count("Unavailable"),6)

    def test_upstream_labels_and_services_match_shipped_pin(self):
        path=os.getenv("AI_VAULT_TEST_UPSTREAM")
        if not path:
            self.skipTest("Set AI_VAULT_TEST_UPSTREAM to the pinned AI Vault checkout")
        source=(Path(path)/"bin/ai_vault_actions.py").read_bytes()
        self.assertEqual(hashlib.sha256(source).hexdigest(),key_status.ACTIONS_PIN)
        matches = [node.value for node in ast.parse(source).body if isinstance(node,ast.Assign)
                   and any(isinstance(target,ast.Name) and target.id=="KEYS" for target in node.targets)]
        self.assertEqual(len(matches),1)
        self.assertEqual(ast.literal_eval(matches[0]),key_status.STOCK_KEYS)


if __name__=="__main__":
    unittest.main()
