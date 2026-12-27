"""Tools for the agents that cover single pipeline steps: Threat (plan), Test, Image (package) and Deploy.
Plain code finds things here. The AI agents only explain them. A HIGH finding stops a normal approval."""
import re
import guardian

ADVISORS = ("threat", "test", "image", "deploy")
# Versions that no longer get security updates (checked December 2026).
TOO_OLD = {"python": (3, 10), "node": (20,), "ubuntu": (20, 4), "debian": (11,), "alpine": (3, 19), "golang": (1, 23), "php": (8, 1)}
OLD_NAMES = {"stretch", "buster", "bullseye", "bionic", "focal", "xenial"}

def finding(stage, severity, file, rule, message, fix):
    return {"stage": stage, "severity": severity, "file": file, "rule": rule, "message": message, "fix": fix}

def tagged(files, tag):
    return {n: t for n, t in files.items() if tag in guardian.tags_for(n, t)}

def is_test(name):
    return bool(re.search(r"(^|/)(tests?|spec)/|(^|/)test_[^/]*\.py$|_test\.(py|sh)$|\.bats$", name))

def image(files):
    out = []
    for name, text in tagged(files, "#docker").items():
        lines = [l for _, l in guardian.logical_lines(text, True) if l and not l.startswith("#")]
        has = lambda pattern: any(re.search(pattern, l, re.I) for l in lines)
        add = lambda *a: out.append(finding("image", a[0], name, *a[1:]))
        for l in lines:
            m = re.match(r"FROM\s+(?:--\S+\s+)*(\S+)", l, re.I)
            if m:
                base, _, tag = m[1].split("@")[0].split("/")[-1].partition(":")
                version = re.match(r"v?(\d+(?:\.\d+)*)", tag)
                have = tuple(int(x) for x in version[1].split(".")) if version and base in TOO_OLD else ()
                old = len(have) >= len(TOO_OLD.get(base, ())) > 0 and have[:len(TOO_OLD[base])] <= TOO_OLD[base]
                if old or OLD_NAMES & set(re.split(r"[-_.]", tag)):
                    add("MEDIUM", "IMAGE-TOO-OLD", f"{base}:{tag} no longer gets security updates", "Move to a version that is still supported")
        if has(r"^(ENV|ARG)\s+.*\b\w*(PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY)\w*(=|\s+)[\"']?[^\s\"'$]{4,}"):
            add("HIGH", "IMAGE-SECRET-INSIDE", "A password is baked into the image. Anyone with the image can read it", "Pass it when the container starts, from a Secret")
        if has(r"^ADD\s+(--\S+\s+)*https?://"):
            add("MEDIUM", "IMAGE-ADD-URL", "ADD downloads a file without checking it", "Use curl and check the sha256")
        if has(r"^EXPOSE\s+.*\b22\b"):
            add("MEDIUM", "IMAGE-SSH", "The container opens port 22 (SSH)", "Remove SSH. Use kubectl exec when you must look inside")
        if has(r"^COPY\s+(--\S+\s+)*\.\s") and not any(n.endswith(".dockerignore") for n in files):
            add("LOW", "IMAGE-COPY-ALL", "COPY . copies everything, maybe also .env or .git", "Add a .dockerignore file, or copy only what is needed")
    return out

def deploy(files):
    out = []
    docs = [(n, d) for n, t in tagged(files, "#k8s").items() for d in re.split(r"(?m)^---.*$", t)]
    docs = [(n, "\n".join(l for l in d.split("\n") if not l.strip().startswith("#"))) for n, d in docs]
    kind = lambda d: (re.search(r"^kind:\s*[\"']?(\w+)", d, re.M) or ["", ""])[1]
    has_policy = any(kind(d) == "NetworkPolicy" for _, d in docs)
    for name, d in docs:
        k, add = kind(d), lambda *a: out.append(finding("deploy", a[0], name, *a[1:]))
        if k == "Service" and re.search(r"^\s*type:\s*[\"']?(LoadBalancer|NodePort)", d, re.M):
            add("MEDIUM", "DEPLOY-PUBLIC", "The app is opened to the outside of the cluster", "Use ClusterIP, and an Ingress with HTTPS in front")
        if k == "Ingress" and not re.search(r"^\s*tls:", d, re.M):
            add("MEDIUM", "DEPLOY-NO-HTTPS", "The public address has no HTTPS", "Add a tls section with a certificate")
        if k in ("Role", "ClusterRole") and re.search(r"(verbs|resources):\s*(\[[^\]]*[\"']\*|\s*\n\s*-\s*[\"']?\*)", d):
            add("HIGH", "DEPLOY-ROLE-STAR", "The role allows everything (*)", "List only the actions and things it needs")
        if k in ("Deployment", "StatefulSet", "DaemonSet"):
            if not re.search(r"readinessProbe:|livenessProbe:", d):
                add("LOW", "DEPLOY-NO-HEALTH", "No health check, so Kubernetes cannot see when the app is stuck", "Add readinessProbe and livenessProbe")
            if not re.search(r"readOnlyRootFilesystem:\s*true", d):
                add("LOW", "DEPLOY-WRITABLE", "An attacker could change files inside the container", "Set readOnlyRootFilesystem: true")
            if k == "Deployment" and not has_policy:
                add("LOW", "DEPLOY-NO-NETWORK-RULES", "No NetworkPolicy here, so every pod may call this one", "Add a NetworkPolicy that allows only what is needed")
    return out

def test(files):
    code = [n for n, t in files.items() if re.search(r"\.py$|\.(sh|bash)$", n) and not is_test(n)]
    tests = [n for n in files if is_test(n)]
    if code and not tests:
        return [finding("test", "LOW", ", ".join(code[:5]), "TEST-NONE", f"{len(code)} code file(s) changed, but no tests came with them", "Add at least one test for the risky part")]
    return []

SIGNS = [("takes input from users", r"request\.(args|form|json|get)|input\(|\$[1-9]\b"), ("talks to a database", r"sqlite3|psycopg|mysql|\.execute\("),
         ("uses passwords or keys", r"(?i)password|secret|api_?key|token"), ("runs system commands", r"subprocess|os\.system|\beval\b"),
         ("downloads things", r"\bcurl\b|\bwget\b|urllib|requests\."), ("deletes files", r"\brm\s+-|shutil\.rmtree|os\.remove"),
         ("listens on the network", r"0\.0\.0\.0|EXPOSE|containerPort|listen\("), ("changes cloud or cluster settings", r"^resource\s+\"|^kind:"),
         ("can change the pipeline", r"^permissions:|^\s*uses:")]

def threat(files):
    """What an attacker would look at first. Facts for the Threat agent, not problems by themselves."""
    return [{"sign": sign, "files": where} for sign, p in SIGNS if (where := [n for n, t in files.items() if re.search(p, t, re.M)][:8])]

def wanted(files):
    """Which of these agents have something to do for this change."""
    out = ["threat"] if files else []
    if any(re.search(r"\.(py|sh|bash)$", n) for n in files):
        out.append("test")
    if tagged(files, "#docker"):
        out.append("image")
    if tagged(files, "#k8s"):
        out.append("deploy")
    return out

def check(files):
    return {"findings": test(files) + image(files) + deploy(files), "surface": threat(files)}
