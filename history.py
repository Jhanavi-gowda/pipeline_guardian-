"""The SECRETS agent's tool. It reads every old commit of a repo and looks for passwords and keys that were once saved.
Deleting a password in a new commit does not help: anyone can still open the old commit. The found value is never shown."""
import re, subprocess
import guardian

KINDS = [   # (what it is, pattern). Known key shapes first, so they win over the general rule.
    ("AWS key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("GitHub token", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b"),
    ("AI service key", r"\bsk-[A-Za-z0-9_-]{20,}"),
    ("Google key", r"\bAIza[0-9A-Za-z_-]{35}"),
    ("Slack token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    ("Private key", r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----"),
    ("Password in a web address", r"\b[a-z][a-z0-9+]*://[^\s:/@\"'${}<>]+:([^\s:/@\"'${}<>]{4,})@"),
    ("Password or secret", r"(?i)\b\w*(?:password|passwd|secret|token|api_?key)\w*[\"']?\s*[=:]\s*[\"']([^\"'\s${}<>()]{6,})[\"']"),
    ("Password or secret", r"^\s*(?:export\s+)?\w*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY)\w*=([^\s\"'${}<>()]{6,})\s*$"),
]
KINDS = [(k, re.compile(p)) for k, p in KINDS]
PLACEHOLDER = re.compile(r"(?i)^(x+|\*+|\.+|change-?me.*|your[-_ ].*|example.*|placeholder|none|null|true|false|test)$")
MAX_LINES, MAX_FOUND = 3_000_000, 100

def look(line):
    """Return (kind, value) for the first secret in one line, or None."""
    for kind, pattern in KINDS:
        m = pattern.search(line)
        if m:
            value = m.group(1) if m.groups() else m.group(0)
            if not PLACEHOLDER.match(value):
                return kind, value
    return None

def scan(repo, ignore=(), now_files=""):
    """Go through every added line of every commit. Returns (findings, notes)."""
    cmd = ["git", "-C", str(repo), "log", "-p", "-U0", "--no-color", "--no-ext-diff", "--no-textconv", "--no-renames", "--format=%x01%H %as"]
    found, notes, commit, day, file, count, header = {}, [], "", "", "", 0, False
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, errors="replace") as p:
        for line in p.stdout:
            count += 1
            if count > MAX_LINES or len(found) > MAX_FOUND:
                notes.append("The history is very long or full of secrets, so only a part of it was checked.")
                p.kill()
                break
            if line.startswith("\x01"):
                commit, day = line[1:].split()
            elif line.startswith("diff --git "):
                header = True                 # only here is "+++ name" a file name, elsewhere it is normal text
            elif line.startswith("@@ "):
                header = False
            elif header:
                if line.startswith("+++ "):
                    file = line[4:].strip().strip('"').removeprefix("b/")
            elif line.startswith("+") and len(line) < 5000 and not guardian.is_ignored(file, ignore):
                hit = look(line[1:])
                if hit:      # newest commit comes first, so the last one we see is where it began
                    found[hit] = {"kind": hit[0], "file": file, "commit": commit[:10], "date": day,
                                  "shown": hit[1][:4] + "***" if hit[0] not in ("Private key", "Password or secret", "Password in a web address") else "***",
                                  "still_there": hit[1] in now_files}
    if not notes and p.returncode:
        notes.append("Reading the old commits failed, so they were not fully checked.")
    return list(found.values())[:MAX_FOUND], notes
