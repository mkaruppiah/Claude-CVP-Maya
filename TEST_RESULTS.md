# Test results (31 December 2026)

Made-up data only, on one Windows computer. Claude was used through a personal Claude Pro account. This is a learning prototype, not a production monitoring system.

## Workflow check
| Check | Result |
|---|---|
| Automated tests | 15 of 15 passed |
| Clean login and CloudTrail samples | No alerts, nothing sent to Claude |
| OpenSSH-style and Windows attack samples | Alerts raised and explained |
| CloudTrail attack sample | Alerts raised and explained |
| Redaction of an email and token | Masked |
| Chat fallback to Ollama (llama3.2:3b) | Answered |
| triage.py | Rerun; assessment produced |

## Detection and false alarms
Measured with `tests/evaluate.py`, which replaces Claude with a stand-in.

| Detector | Takeovers caught | Normal cases falsely flagged |
|---|---|---|
| detect.py | 3 of 5 | 1 of 5 |
| cloudtrail.py | 3 of 4 | 2 of 4 |

The sample is small and hand-written, so these figures do not describe real-world accuracy.

## Known gaps
- Slow guessing can be missed. cloudtrail.py can also miss guesses from several addresses.
- A real user with repeated typos, or an administrator creating a key for someone else, can be flagged.
- Pattern-based redaction can miss data.
- The `vulnerable-lab` local model returned planted demo text. The fallback now uses a different model; `vulnerable-lab` itself is unchanged.

## Code review
Claude Code reported 0 critical, 0 high, 5 medium and 6 low findings. All 11 are addressed.

## Not done
Testing on real logs and penetration testing.
