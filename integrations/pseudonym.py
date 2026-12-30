"""Swap usernames and IPv4 addresses for placeholders before text leaves the computer."""
import ipaddress, re

KEEP = {"root", "admin", "administrator", "system"}  # generic accounts, useful to the analysis
INTERNAL = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")]
NAME = r"([\w$][\w.$-]*[\w$]|[\w$])"
USER_PATTERNS = [
    rf"\bfor (?:invalid user )?{NAME} from\b",
    rf"\b(?:caller|target|user|USER)={NAME}",
    rf"\baccount {NAME} created by\b",
    rf"\bcreated by {NAME}",
    rf"\buseradd (?:-\S+ )*{NAME}",
    rf"\bsudo:\s+{NAME} :",
]
IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\.?\d)")

def mask(text):
    """Return (masked text, {placeholder: original})."""
    names, counts = {}, {}

    def placeholder(kind, value):
        for key, original in names.items():
            if original == value:
                return key
        counts[kind] = counts.get(kind, 0) + 1
        key = f"{kind}-{counts[kind]}"
        names[key] = value
        return key

    def swap_ip(match):
        try:
            address = ipaddress.ip_address(match.group())
        except ValueError:
            return match.group()
        kind = "INTERNAL-IP" if any(address in n for n in INTERNAL) else "EXTERNAL-IP"
        return placeholder(kind, match.group())

    users = []
    for pattern in USER_PATTERNS:
        users += re.findall(pattern, text)
    text = IPV4.sub(swap_ip, text)
    for user in dict.fromkeys(users):
        if user.lower() not in KEEP:
            key = placeholder("USER", user)
            text = re.sub(rf"(?<![\w.$-]){re.escape(user)}(?![\w$-])", lambda m: key, text)
    return text, names

def unmask(text, names):
    """Put the real values back into Claude's answer, on this computer only."""
    return re.sub(r"\b(?:USER|INTERNAL-IP|EXTERNAL-IP)-\d+\b",
                  lambda m: names.get(m.group(), m.group()), text)
