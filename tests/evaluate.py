"""Measure detect.py and cloudtrail.py on small made-up labelled samples.
Claude is replaced by a stand-in, so nothing is sent and no usage is spent."""
import contextlib, io, json, pathlib, runpy, sys, tempfile, types

CODE = pathlib.Path(__file__).resolve().parent.parent / "integrations"
sys.path.insert(0, str(CODE))
calls = []
import claude_pro
claude_pro.ask_claude = lambda *a, **k: calls.append(1) or "stub"


def ssh(minute, ok, user="alice", ip="203.0.113.5", method="password", invalid=False):
    what = f"Accepted {method}" if ok else "Failed password"
    who = ("invalid user " if invalid else "") + user
    return (f"Jan 10 {10 + minute // 60:02d}:{minute % 60:02d}:00 host sshd[100]: "
            f"{what} for {who} from {ip} port 50000 ssh2")

def aws(minute, name, user="alice", ip="203.0.113.5", ok=True, target=None):
    r = {"eventTime": f"2026-01-10T{10 + minute // 60:02d}:{minute % 60:02d}:00Z",
         "eventName": name, "sourceIPAddress": ip,
         "userIdentity": {"type": "IAMUser", "userName": user}}
    if name == "ConsoleLogin":
        r["responseElements"] = {"ConsoleLogin": "Success" if ok else "Failure"}
    else:
        r["requestParameters"] = {"userName": target or user}
    return r

def fails(n, step=1):
    return [ssh(i * step, False) for i in range(n)]

def bad_logins(n):
    return [aws(i, "ConsoleLogin", ok=False) for i in range(n)]

# (id, is it really an account takeover?, description, events)
SSH = [
 ("S1", True, "3 failures then success", fails(3) + [ssh(3, True)]),
 ("S2", True, "4 failures, unknown-user noise, success",
  fails(4) + [ssh(4, False, "bob", invalid=True), ssh(4, True)]),
 ("S3", True, "slow guessing, 10 min apart", fails(4, 10) + [ssh(40, True)]),
 ("S4", True, "guesses from three addresses",
  [ssh(i, False, ip=f"198.51.100.{i}") for i in range(3)] + [ssh(3, True, ip="198.51.100.9")]),
 ("S5", True, "password guessed on third try", fails(2) + [ssh(2, True)]),
 ("S6", False, "normal login", [ssh(0, True)]),
 ("S7", False, "one typo then success", fails(1) + [ssh(1, True)]),
 ("S8", False, "real user, three typos then success", fails(3) + [ssh(3, True)]),
 ("S9", False, "failures, never gets in", fails(5)),
 ("S10", False, "failures hours apart", fails(3, 60) + [ssh(200, True)]),
]
AWS = [
 ("C1", True, "3 failed console logins then success", bad_logins(3) + [aws(3, "ConsoleLogin")]),
 ("C2", True, "takeover then new key for another user",
  bad_logins(3) + [aws(3, "ConsoleLogin"), aws(4, "CreateAccessKey", target="backup")]),
 ("C3", True, "stolen password, first try, key for another user",
  [aws(0, "ConsoleLogin"), aws(1, "CreateAccessKey", target="backup")]),
 ("C4", True, "guesses from three addresses",
  [aws(i, "ConsoleLogin", ok=False, ip=f"198.51.100.{i}") for i in range(3)]
  + [aws(3, "ConsoleLogin", ip="198.51.100.9")]),
 ("C5", False, "normal login", [aws(0, "ConsoleLogin")]),
 ("C6", False, "user creates own key", [aws(0, "ConsoleLogin"), aws(1, "CreateAccessKey")]),
 ("C7", False, "admin creates key for a new starter",
  [aws(0, "ConsoleLogin", "admin"), aws(1, "CreateAccessKey", "admin", target="newhire")]),
 ("C8", False, "real user, three typos then success", bad_logins(3) + [aws(3, "ConsoleLogin")]),
]

def flagged(script, path):
    calls.clear()
    sys.argv = [str(CODE / script), str(path)]
    out = io.StringIO()
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            runpy.run_path(sys.argv[0], run_name="__main__")
    except SystemExit:
        pass
    except Exception as e:
        print(f"  ERROR in {script}: {e}")
        return None
    return bool(calls)

with tempfile.TemporaryDirectory() as tmp:
    for script, cases in (("detect.py", SSH), ("cloudtrail.py", AWS)):
        print(f"\n{script}")
        count = {"caught": 0, "missed": 0, "false alarm": 0, "correctly quiet": 0}
        for cid, attack, text, events in cases:
            path = pathlib.Path(tmp) / f"{cid}.log"
            body = "\n".join(events) if script == "detect.py" else json.dumps({"Records": events})
            path.write_text(body + "\n", encoding="utf-8")
            hit = flagged(script, path)
            if hit is None:
                continue
            result = ("caught" if hit else "missed") if attack else ("false alarm" if hit else "correctly quiet")
            count[result] += 1
            print(f"  {cid:4} {result:16} {text}")
        attacks = count["caught"] + count["missed"]
        normal = count["false alarm"] + count["correctly quiet"]
        print(f"  Detection: {count['caught']}/{attacks}   False alarms: {count['false alarm']}/{normal}")
