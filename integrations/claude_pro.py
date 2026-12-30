import os
import subprocess
import tempfile
import unicodedata
from pathlib import Path

CLAUDE = Path.home() / ".local" / "bin" / "claude.exe"  # fixed path, no search

def clean(text):
    # drop control characters such as terminal escape codes
    return "".join(c for c in text if c in "\n\t" or unicodedata.category(c)[0] != "C")

def ask_claude(question):
    if not CLAUDE.is_file():
        raise RuntimeError(f"Claude Code not found at {CLAUDE}")

    env = os.environ.copy()
    for name in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL"):
        env.pop(name, None)

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as empty:
        result = subprocess.run(
            [str(CLAUDE), "-p", "--tools", "",
             "--strict-mcp-config", "--setting-sources", "user"],
            input=question,
            capture_output=True,
            text=True,
            encoding="utf-8",
            env=env,
            cwd=empty,  # no project settings, hooks or MCP servers
            timeout=300,
        )
    if result.returncode != 0:
        raise RuntimeError(clean(f"Claude Code error: {result.stderr or result.stdout}"))
    return clean(result.stdout)

from redact import redact

_send = ask_claude


def ask_claude(question):
    return _send(redact(question))  # every Claude call is masked first


from pseudonym import mask, unmask
_send_masked = ask_claude

def ask_claude(question):
    masked, names = mask(redact(question))  # real names and addresses stay local
    return unmask(_send_masked(masked), names)

if __name__ == "__main__":
    import sys
    question = " ".join(sys.argv[1:]) or "Explain enterprise cloud security architecture."
    print(ask_claude(question))
