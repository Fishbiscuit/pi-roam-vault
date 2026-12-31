"""Metadata-only checks for the local owner's six stock AI Vault Keychain items."""

import ctypes
import os
import pwd
import sys
import threading


ACTIONS_PIN = "71b564e04cd9c454a18c0831807c33e33b2ac100dfa1801d1c67271e5c0ab9b6"
FRAMEWORK = "/System/Library/Frameworks/Security.framework/Security"
STOCK_KEYS = {
    "anthropic": ("Anthropic", "ANTHROPIC_API_KEY"),
    "openai": ("OpenAI", "OPENAI_API_KEY"),
    "gemini": ("Gemini", "GEMINI_API_KEY"),
    "openrouter": ("OpenRouter", "OPENROUTER_API_KEY"),
    "ollama": ("Ollama Cloud", "OLLAMA_API_KEY"),
    "github": ("GitHub", "AI_VAULT_SERVICE_GITHUB"),
}
ERR_SEC_ITEM_NOT_FOUND = -25300
QUERY_LOCK = threading.Lock()


class MetadataLookup:
    def __init__(self):
        framework = ctypes.CDLL(FRAMEWORK)
        self.get_interaction = framework.SecKeychainGetUserInteractionAllowed
        self.get_interaction.argtypes = [ctypes.POINTER(ctypes.c_ubyte)]
        self.get_interaction.restype = ctypes.c_int32
        self.set_interaction = framework.SecKeychainSetUserInteractionAllowed
        self.set_interaction.argtypes = [ctypes.c_ubyte]
        self.set_interaction.restype = ctypes.c_int32
        self.find = framework.SecKeychainFindGenericPassword
        self.find.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_char_p,
                             ctypes.c_uint32, ctypes.c_char_p, ctypes.c_void_p,
                             ctypes.c_void_p, ctypes.c_void_p]
        self.find.restype = ctypes.c_int32

    def statuses(self, account, services):
        """Return OSStatus mappings without a password, data length or item reference."""
        name = account.encode("utf-8")
        results = {service: None for service in services}
        with QUERY_LOCK:
            previous = ctypes.c_ubyte()
            if self.get_interaction(ctypes.byref(previous)) != 0 or previous.value not in (0, 1):
                return results
            if self.set_interaction(0) != 0:
                return results
            try:
                for service in services:
                    item = service.encode("ascii")
                    status = self.find(None, len(item), item, len(name), name, None, None, None)
                    if status == 0:
                        results[service] = True
                    elif status == ERR_SEC_ITEM_NOT_FOUND:
                        results[service] = False
            finally:
                restored = self.set_interaction(previous.value)
            if restored != 0:
                return dict.fromkeys(services)
        return results


def read_statuses(v, targets):
    """The broker checks the Roam owner before exposing this local inventory."""
    if (v.base != "vault-base" or not isinstance(v.c.get("desktop"), dict)
            or v.c["desktop"].get("bin/ai_vault_actions.py") != ACTIONS_PIN):
        raise ValueError("Pinned AI Vault Keychain controls are unavailable")
    if any(type(target) is not str or target not in STOCK_KEYS for target in targets):
        raise ValueError("Unknown stock Keychain provider")
    if sys.platform != "darwin":
        return dict.fromkeys(targets)
    services = {target: "ai-sandbox:" + STOCK_KEYS[target][1] for target in targets}
    try:
        owner = pwd.getpwuid(os.getuid())
        if owner.pw_uid == 0 or not owner.pw_name:
            return dict.fromkeys(targets)
        present = MetadataLookup().statuses(owner.pw_name, tuple(services.values()))
    except (AttributeError, KeyError, OSError, UnicodeError):
        return dict.fromkeys(targets)
    return {target: present[service] for target, service in services.items()}


def inventory(v):
    values = read_statuses(v, tuple(STOCK_KEYS))
    statuses = {True: "Configured", False: "Missing", None: "Unavailable"}
    return "\n".join(f"{STOCK_KEYS[target][0]} · {statuses[values[target]]}" for target in STOCK_KEYS)


def present(v, target):
    """True if present, False if missing, and None when the lookup is unavailable."""
    return read_statuses(v, (target,))[target]
