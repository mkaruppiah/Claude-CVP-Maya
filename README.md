# AI Cybersecurity Lab

Small defensive security tools that use Claude through a Claude Pro login.

| File (in integrations) | Purpose |
|---|---|
| chat.py | Ask questions; falls back to local Ollama |
| claude_pro.py | Calls Claude Code with built-in tools off |
| claude_client.py | API version; needs an API key with credit |
| detect.py | Flags repeated failed logins followed by a success |
| triage.py | Sends a log to Claude for review |

## Run (from the project folder)

    .\venv\Scripts\Activate.ps1
    python integrations\chat.py
    python integrations\detect.py <logfile>
    python integrations\triage.py <logfile>

## Safety

- Analyse only logs you are authorised to use; remove secrets and personal data first.
- Never commit .env or API keys.
- The Claude login is personal; do not share it.
