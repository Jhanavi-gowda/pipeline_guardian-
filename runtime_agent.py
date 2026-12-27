"""The RUNTIME agent. It watches the apps that are already running in the cluster.
It may only READ the list of pods. It cannot change anything, has no AI key, and never sends the values of settings."""
import json, os, pathlib, re, signal, ssl, sys, time, urllib.error, urllib.request
import guardian

ACCOUNT = pathlib.Path("/var/run/secrets/kubernetes.io/serviceaccount")
API = os.environ.get("KUBE_API", "https://kubernetes.default.svc")
SKIP = set(re.split(r"[\s,]+", os.environ.get("GUARDIAN_RUNTIME_SKIP", "kube-system kube-public kube-node-lease local-path-storage")))
EVERY = 20
STUCK = {"CrashLoopBackOff": "It keeps crashing", "ImagePullBackOff": "Its image cannot be downloaded", "ErrImagePull": "Its image cannot be downloaded",
         "CreateContainerConfigError": "A setting or Secret it needs is missing", "RunContainerError": "It cannot start"}

def look(pod):
    """Alerts for one pod: (level, rule, text)."""
    spec, status, out = pod["spec"], pod.get("status", {}), []
    states = {s["name"]: s for s in (status.get("containerStatuses") or []) + (status.get("initContainerStatuses") or [])}
    podsec = spec.get("securityContext") or {}
    if spec.get("hostNetwork") or spec.get("hostPID") or spec.get("hostIPC"):
        out.append(("HIGH", "RUN-ON-NODE", "It shares the network or processes of the machine itself"))
    if any("hostPath" in v for v in spec.get("volumes") or []):
        out.append(("MEDIUM", "RUN-NODE-DISK", "It can read files of the machine itself"))
    for c in spec.get("containers", []) + (spec.get("initContainers") or []):
        sec, st, n = c.get("securityContext") or {}, states.get(c["name"], {}), c["name"]
        waiting = ((st.get("state") or {}).get("waiting") or {}).get("reason")
        if waiting in STUCK:
            out.append(("HIGH", "RUN-STUCK", f"{n}: {STUCK[waiting]} ({waiting})"))
        if ((st.get("lastState") or {}).get("terminated") or {}).get("reason") == "OOMKilled":
            out.append(("HIGH", "RUN-OUT-OF-MEMORY", f"{n}: it was stopped because it used too much memory"))
        if st.get("restartCount", 0) >= 5:
            out.append(("MEDIUM", "RUN-RESTARTS", f"{n}: it restarted {st['restartCount']} times"))
        if sec.get("privileged"):
            out.append(("HIGH", "RUN-PRIVILEGED", f"{n}: it has full control of the machine"))
        if not (sec.get("runAsNonRoot") or podsec.get("runAsNonRoot") or sec.get("runAsUser") or podsec.get("runAsUser")):
            out.append(("MEDIUM", "RUN-AS-ROOT", f"{n}: it may run as root"))
        image = c.get("image", "")
        if "@" not in image and (image.endswith(":latest") or ":" not in image.split("/")[-1]):
            out.append(("MEDIUM", "RUN-LATEST", f"{n}: its image has no fixed version"))
        if not ((c.get("resources") or {}).get("limits") or {}).get("memory"):
            out.append(("LOW", "RUN-NO-LIMIT", f"{n}: no memory limit"))
        for e in c.get("env") or []:
            if e.get("value") and re.search(guardian.SECRET_WORD, e.get("name", ""), re.I):
                out.append(("HIGH", "RUN-OPEN-SECRET", f"{n}: the setting {e['name'][:60]} holds a password in plain text"))
    return out

def summary(pods):
    """One line per running app. Pods of the same app are counted together."""
    apps = {}
    for p in pods:
        meta, phase = p["metadata"], p.get("status", {}).get("phase")
        if meta["namespace"] in SKIP or phase in ("Succeeded", "Failed") or meta.get("deletionTimestamp"):
            continue
        labels = meta.get("labels") or {}
        app = labels.get("app") or labels.get("app.kubernetes.io/name") or meta["name"]
        a = apps.setdefault((meta["namespace"], app), {"namespace": meta["namespace"], "app": app, "pods": 0, "ready": 0, "alerts": {}})
        a["pods"] += 1
        a["ready"] += any(c["type"] == "Ready" and c["status"] == "True" for c in p.get("status", {}).get("conditions") or [])
        for level, rule, text in look(p):
            a["alerts"][(rule, re.sub(r"\d+ times", "many times", text))] = {"level": level, "rule": rule, "text": text}
    return [{**a, "alerts": list(a["alerts"].values())} for _, a in sorted(apps.items())]

def main():
    url, door = os.environ["MANAGER_URL"].rstrip("/"), os.environ["GUARDIAN_RUNTIME_DOOR"]
    ca = ACCOUNT / "ca.crt"
    cluster = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=str(ca) if ca.is_file() else None)))
    direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    print("Runtime agent started", flush=True)
    while True:
        try:
            token = (ACCOUNT / "token").read_text().strip() if (ACCOUNT / "token").is_file() else ""      # Kubernetes renews it, so read it each time
            pods, more = [], ""
            while True:
                req = urllib.request.Request(f"{API}/api/v1/pods?limit=500" + (f"&continue={more}" if more else ""), headers={"Authorization": "Bearer " + token})
                with cluster.open(req, timeout=20) as r:
                    page = json.load(r)
                pods += page["items"]
                more = (page.get("metadata") or {}).get("continue") or ""
                if not more:
                    break
            req = urllib.request.Request(url + "/internal/runtime/report", data=json.dumps({"apps": summary(pods)[:500]}).encode(),
                                         headers={"Authorization": "Bearer " + door, "Content-Type": "application/json"})
            direct.open(req, timeout=20).close()
        except urllib.error.HTTPError as e:
            print(f"Got answer {e.code} from {e.url.split('?')[0]}. Trying again.", flush=True)
        except (OSError, ValueError, KeyError, TypeError) as e:
            print("Cannot work right now, trying again:", guardian.clean_error(e), flush=True)
        time.sleep(EVERY)

if __name__ == "__main__":
    main()
