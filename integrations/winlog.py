"""Turn a CSV of Windows logon events into lines that detect.py reads."""
import csv
import re
import sys
import unicodedata

RESULT = {"4625": "failed", "4624": "accepted"}


def safe(value):
    # Account names can be chosen by an attacker: no spaces or control characters.
    text = re.sub(r"\s+", "_", (value or "").strip())
    return "".join(c for c in text if not unicodedata.category(c).startswith("C")) or "-"


def convert(rows):
    for row in sorted(rows, key=lambda r: r["TimeCreated"]):
        time, event = safe(row["TimeCreated"]), safe(row["Id"])
        account = safe(row["Account"])
        if event in RESULT:
            yield f"{time} windows {RESULT[event]} logon for {account} from {safe(row['Source'])}"
        elif event == "4720":
            yield f"{time} windows account {account} created by {safe(row['Subject'])}"


if __name__ == "__main__":
    with open(sys.argv[1], newline="", encoding="utf-8-sig") as handle:
        text = "\n".join(convert(csv.DictReader(handle))) + "\n"
    if len(sys.argv) > 2:  # write the file ourselves so the encoding is always UTF-8
        with open(sys.argv[2], "w", encoding="utf-8") as out:
            out.write(text)
    else:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stdout.write(text)
