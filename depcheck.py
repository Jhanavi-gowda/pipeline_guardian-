"""The DEPENDENCY agent's tool. It reads which libraries a project uses and asks OSV.dev (a free, public list of
known security holes, run by Google) about each one. Only library names and versions are sent, never your code."""
import json, os, re, urllib.parse, urllib.request

OSV = os.environ.get("OSV_URL", "https://api.osv.dev/v1")
MAX_PACKAGES, MAX_DETAILS = 500, 150
LEVELS = {"CRITICAL": "HIGH", "HIGH": "HIGH", "MODERATE": "MEDIUM", "MEDIUM": "MEDIUM", "LOW": "LOW"}

def is_dep_file(name):
    return bool(re.fullmatch(r"requirements[\w.-]*\.txt|package(-lock)?\.json", name.split("/")[-1]))

def finding(file, name, version, rule, severity, message, fix=""):
    return {"file": file, "package": name, "version": version, "rule": rule, "severity": severity, "message": message, "fix": fix}

def parse(files):
    """Return (packages, findings). A library without an exact version cannot be checked, so that is a finding too."""
    packages, findings = {}, []
    for file, text in files.items():
        base = file.split("/")[-1]
        if not is_dep_file(file):
            continue
        if base.endswith(".txt"):
            for line in text.replace("\\\n", " ").splitlines():
                line = re.split(r"\s#|^#|;|\s--", line.strip())[0].strip()
                if not line or line.startswith("-"):
                    continue
                m = re.match(r"([A-Za-z0-9][\w.-]*)\s*(?:\[[^\]]*\])?\s*(.*)$", line)
                if not m or "://" in line:
                    findings.append(finding(file, line[:80], "", "DEP-UNKNOWN", "MEDIUM", "Installed from a web address, so it cannot be looked up"))
                    continue
                name, spec = re.sub(r"[-_.]+", "-", m[1]).lower(), m[2].replace(" ", "")
                exact = re.fullmatch(r"={2,3}([\w.!+-]+)", spec)
                if exact:
                    packages[("PyPI", name, exact[1])] = file
                else:
                    findings.append(finding(file, name, spec, "DEP-NO-VERSION", "MEDIUM", "No exact version, so it can change by itself", "Write the exact version with =="))
            continue
        try:
            data = json.loads(text)
            assert isinstance(data, dict)
        except (ValueError, AssertionError):
            findings.append(finding(file, base, "", "DEP-UNREADABLE", "HIGH", "This file is not valid JSON, so its libraries were not checked"))
            continue
        if base == "package-lock.json":
            for path, info in (data.get("packages") or {}).items():
                if "node_modules/" in path and isinstance(info, dict) and info.get("version") and not info.get("link"):
                    packages[("npm", info.get("name") or path.split("node_modules/")[-1], info["version"])] = file
            todo = [] if data.get("packages") else [data.get("dependencies") or {}]
            while todo:                                    # the older lock file style is a tree
                for name, info in todo.pop().items():
                    if isinstance(info, dict):
                        if info.get("version"):
                            packages[("npm", name, info["version"])] = file
                        todo.append(info.get("dependencies") or {})
        elif file[:-len("package.json")] + "package-lock.json" not in files and (data.get("dependencies") or data.get("devDependencies")):
            findings.append(finding(file, base, "", "DEP-NO-LOCK", "MEDIUM", "No package-lock.json, so the exact versions are unknown", "Run npm install and add package-lock.json"))
    return packages, findings

def ask(path, body=None):
    req = urllib.request.Request(OSV + path, data=None if body is None else json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)

def number(version):
    return tuple(int(n) for n in re.findall(r"\d+", version)[:4])

def fixed_in(record, name, version):
    """The smallest fixed version that is newer than ours."""
    found = [e["fixed"] for a in record.get("affected", []) if a.get("package", {}).get("name", "").lower() == name.lower()
             for r in a.get("ranges", []) if r.get("type") != "GIT" for e in r.get("events", []) if "fixed" in e]
    newer = sorted((v for v in found if number(v) > number(version)), key=number)
    return newer[0] if newer else ""

def check(files):
    """Returns {"checked": how many, "findings": [...], "error": text or None}."""
    packages, findings = parse(files)
    try:
        if len(packages) > MAX_PACKAGES:
            raise ValueError(f"too many libraries ({len(packages)}, the limit is {MAX_PACKAGES})")
        keys, hits, records = list(packages), {}, {}
        for i in range(0, len(keys), 100):
            part = keys[i:i + 100]
            answer = ask("/querybatch", {"queries": [{"package": {"ecosystem": e, "name": n}, "version": v} for e, n, v in part]})
            if len(answer["results"]) != len(part):
                raise ValueError("OSV sent an incomplete answer")
            hits.update({k: [v["id"] for v in (r or {}).get("vulns") or []] for k, r in zip(part, answer["results"])})
        ids = sorted({i for v in hits.values() for i in v})
        for i in ids[:MAX_DETAILS]:
            records[i] = ask("/vulns/" + urllib.parse.quote(i))
        for (eco, name, version), found in hits.items():
            seen = set()
            # The same hole often has several names. GHSA records say how bad it is, so read them first.
            for i in sorted(found, key=lambda i: not i.startswith("GHSA")):
                rec = records.get(i, {})
                names = {i, *rec.get("aliases", [])}
                if names & seen:
                    continue
                seen |= names
                level = LEVELS.get(str((rec.get("database_specific") or {}).get("severity", "")).upper(), "MEDIUM")
                cve = next((n for n in sorted(names) if n.startswith("CVE-")), i)
                fix = fixed_in(rec, name, version)
                findings.append(finding(packages[(eco, name, version)], name, version, cve, level,
                                        (rec.get("summary") or "Known security hole")[:200], f"Use {fix} or newer" if fix else "No fixed version yet"))
    except (OSError, ValueError, KeyError, TypeError) as e:
        return {"checked": 0, "findings": findings, "error": f"{type(e).__name__}: {e}"[:200]}
    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    return {"checked": len(packages), "findings": sorted(findings, key=lambda f: (order[f["severity"]], f["package"])), "error": None}
