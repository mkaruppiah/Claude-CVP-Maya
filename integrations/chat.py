import urllib.request
# Never send local Ollama prompts through a system proxy.
urllib.request.install_opener(urllib.request.build_opener(urllib.request.ProxyHandler({})))
import json
import subprocess
import urllib.request
from pathlib import Path
from urllib.parse import urlparse
from dotenv import dotenv_values
from claude_pro import ask_claude, clean

config = dotenv_values(Path(__file__).resolve().parent.parent / ".env")
OLLAMA = config.get("OLLAMA_BASE_URL") or "http://localhost:11434"
url = urlparse(OLLAMA)
if url.scheme not in ("http", "https") or url.hostname not in ("localhost", "127.0.0.1", "::1"):
    raise SystemExit("OLLAMA_BASE_URL must point to this machine")

def ask_ollama(question):
    model = config.get("OLLAMA_MODEL")
    if not model:
        with urllib.request.urlopen(f"{OLLAMA}/api/tags", timeout=10) as r:
            models = json.load(r)["models"]
        if not models:
            return "Ollama has no models yet. Run: ollama pull llama3.2"
        model = models[0]["name"]
    body = json.dumps({"model": model, "prompt": question, "stream": False}).encode()
    request = urllib.request.Request(f"{OLLAMA}/api/generate", data=body,
                                     headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=300) as r:
        return json.load(r)["response"]

def ask(question):
    try:
        return f"[Claude]\n{ask_claude(question)}"
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as error:
        print(clean(str(error)))
    try:
        return f"[Ollama]\n{clean(ask_ollama(question))}"
    except (OSError, KeyError, ValueError) as error:
        return f"Ollama failed too: {clean(str(error))}"

while True:
    question = input("\nAsk (or type exit): ").strip()
    if question.lower() == "exit":
        break
    if question:
        print(ask(question))
