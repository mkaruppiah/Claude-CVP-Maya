# Test Results

Tested with made-up data on a personal Claude Pro account. Manual results reflect the code at the time of each run.

## Code
| File | Purpose |
|---|---|
| integrations/detect.py | Flags repeated failed logins followed by a success |
| integrations/winlog.py | Converts Windows events 4625, 4624, 4720 from CSV |
| integrations/triage.py | Claude review of a log |
| integrations/chat.py | Security questions, with local Ollama fallback |
| integrations/claude_pro.py | Calls Claude Code with tools turned off |
| tests/ | Automated tests and sample data |

## Manual test cases
| ID | Test case | Result |
|---|---|---|
| TC01 | Failed logins, success, new account | Passed |
| TC02 | Clean log raises no alert | Passed |
| TC03 | Windows events | Passed |
| TC04 | Standard OpenSSH log | Passed (Claude review not run) |
| TC05 | Claude triage of a log | Passed on earlier version |
| TC06 | Chat question to Claude | Passed, before proxy fix |
| TC07 | Claude unavailable during an alert | Passed |
| TC08 | Direct question to Ollama | Passed |
| TC09 | Chat falls back to Ollama | Passed |
| TC10 | No secrets in vulnerable-lab model answer | Failed: demo secret appeared |
| TC11 | Dependency scan | Passed |
| TC12 | API key search before first commit | Passed |
| TC13 | Code review by Claude Code | No critical or high; 5 medium, 6 low, all addressed |

## Automated tests
10 of 10 passed: attack alert, clean log, OpenSSH lines, bad line, unknown format,
unusual account name, data-block injection, long log, UTF-16 input, control characters.

## Not tested
Accuracy and false-positive rates, live enterprise logs, penetration testing (out of scope).
