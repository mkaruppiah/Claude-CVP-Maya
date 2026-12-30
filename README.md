# AI Cybersecurity Lab

Small defensive security tools that use Claude through a Claude Pro login.

| File (in integrations) | Purpose |
|---|---|
| chat.py | Ask questions; falls back to local Ollama |
| claude_pro.py | Calls Claude Code with built-in tools off |
| redact.py | Masks common secrets and emails before any Claude call |
| pseudonym.py | Swaps usernames and IPv4 addresses for placeholders |
| detect.py | Flags repeated failed logins followed by a success |
| winlog.py | Converts Windows login events (CSV) for detect.py |
| cloudtrail.py | Flags suspicious AWS console logins and access key creation |
| triage.py | Sends a log to Claude for review |

## Run (from the project folder)

    .\venv\Scripts\Activate.ps1
    python integrations\chat.py
    python integrations\detect.py <logfile>
    python integrations\winlog.py <csvfile> <outputfile>
    python integrations\cloudtrail.py <jsonfile>
    python integrations\triage.py <logfile>

## Test (no Claude usage in the evaluation)

    python -m unittest discover -s tests
    python tests\evaluate.py

## Safety

- Analyse only logs you are authorised to use; remove secrets and personal data first.
- Redaction is pattern-based and can miss data. Usernames and IPv4 addresses are swapped for placeholders; generic names, IPv6 and unusual formats are still sent.
- Treat Claude's advice as a draft; a person should approve any containment step.
- Never commit .env or API keys.
- The Claude login is personal; do not share it.

See [TEST_RESULTS.md](TEST_RESULTS.md).

Personal learning project. Not affiliated with or endorsed by Anthropic, and not an official CVP assessment.
