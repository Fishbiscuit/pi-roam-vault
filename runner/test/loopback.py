"""Load the pinned AI Vault proxy with dummy keys and a local upstream."""
import hashlib
import json
from pathlib import Path
import runpy
import sys
import threading

source, port = sys.argv[1:]
binary = Path(source).resolve() / "bin/ai-proxy"
pins = json.loads((Path(__file__).resolve().parents[2] / "upstream.json").read_text())
if hashlib.sha256(binary.read_bytes()).hexdigest() != pins["bin/ai-proxy"]:
    sys.exit("Unexpected proxy source")

listener = int(port)
if not 0 < listener < 65536:
    sys.exit("Invalid fixture port")

proxy = runpy.run_path(str(binary))
names = ("openai", "anthropic", "openrouter", "gemini", "ollama")
with proxy["ProxyServer"](
    ("127.0.0.1", 0),
    "ai_cap_" + "0" * 48,
    {name: proxy["PROVIDERS"][name] for name in names},
    {name: f"fixture-{name}" for name in names},
    {name: ("127.0.0.1", listener, False) for name in names},
    [],
) as server:
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        print(server.server_port, flush=True)
        sys.stdin.buffer.read(1)
    finally:
        server.shutdown()
        worker.join()
