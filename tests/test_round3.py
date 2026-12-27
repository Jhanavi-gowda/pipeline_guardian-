"""Threat, Test, Image, Deploy and Runtime agents, people, backups and HTTPS."""
import base64, json, pathlib, shutil, sqlite3, ssl, subprocess, sys, time, urllib.error, urllib.request

import pytest

import guardian as g, manager as mg, runtime_agent as rt, stages, watcher
from test_manager import BAD, CLEAN, PW, SAMPLE, Client, finish, m      # noqa: F401
from test_round2 import door      # noqa: F401

rules = lambda files: {f["rule"] for f in stages.check(files)["findings"]}

def test_image_checks():
    bad = "FROM python:3.8-slim\nENV DB_PASSWORD=hunter22\nADD https://x.io/a.tgz /a\nCOPY . /app\nEXPOSE 80 22\nUSER app\n"
    assert rules({"Dockerfile": bad}) == {"IMAGE-TOO-OLD", "IMAGE-SECRET-INSIDE", "IMAGE-ADD-URL", "IMAGE-COPY-ALL", "IMAGE-SSH"}
    assert rules({"Dockerfile": "FROM python:3.12-slim\nENV A=1\nCOPY app.py /app/\nUSER app\n"}) == set()
    for base, old in (("node:20", 1), ("node:22", 0), ("ubuntu:20.04", 1), ("ubuntu:24.04", 0), ("debian:bullseye-slim", 1), ("alpine:3.19.1", 1), ("alpine:3.22", 0), ("python:3.10", 1), ("python:3", 0)):
        assert ("IMAGE-TOO-OLD" in rules({"Dockerfile": f"FROM {base}\n"})) == bool(old), base

def test_deploy_checks_and_our_own_files():
    y = "apiVersion: v1\nkind: Service\nspec:\n  type: LoadBalancer\n---\napiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nrules:\n  - apiGroups: ['']\n    resources: ['*']\n    verbs: [get]\n---\napiVersion: networking.k8s.io/v1\nkind: Ingress\nspec: {}\n"
    assert rules({"a.yaml": y}) == {"DEPLOY-PUBLIC", "DEPLOY-ROLE-STAR", "DEPLOY-NO-HTTPS"}
    root = pathlib.Path(mg.__file__).parent
    ours = {f"k8s/{n}": t for n, t in g.load_folder(root / "k8s").items()} | {p.name: p.read_text() for p in root.glob("Dockerfile*")}
    assert {f["severity"] for f in stages.check(ours)["findings"]} <= {"LOW"}

def test_step_agents_run_and_high_blocks(m):
    boss = Client(m, "boss")
    r = boss(f"runs/{finish(m, SAMPLE)}")[1]
    assert set(r["stages"]["say"]) == {"threat", "test", "image", "deploy"} and r["blockers"] == [] and r["watch"]["alarms"] == []
    r = boss(f"runs/{finish(m, {'Dockerfile': 'FROM python:3.12' + chr(10) + 'ENV API_KEY=abcd1234' + chr(10) + 'USER app' + chr(10)})}")[1]
    assert r["blockers"] and "baked into the image" in r["blockers"][0]

def test_advice_agent_may_fail_without_stopping_the_check(m, monkeypatch):
    real = g._call_llm_raw
    def fake(role, *a):
        if role == "threat":
            raise RuntimeError("down")
        return real(role, *a)
    monkeypatch.setattr(g, "_call_llm_raw", fake)
    r = Client(m, "boss")(f"runs/{finish(m, CLEAN)}")[1]
    assert r["status"] == "waiting" and any("threat agent did not answer" in a["text"] and a["level"] == "MEDIUM" for a in r["watch"]["alarms"])

def test_watcher_catches_changed_step_results(m):
    m.submit("dev", SAMPLE, True); m.work_once()
    run = m.next_to_watch(); run["result"]["stages"]["findings"] = []
    assert any(a["level"] == "HIGH" for a in watcher.check(run))

def pod(name="web-1", ns="shop", **spec):
    c = {"name": "c", "image": "shop:1", "resources": {"limits": {"memory": "1Gi"}}, "securityContext": {"runAsNonRoot": True}, **spec.pop("c", {})}
    st = {"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}], "containerStatuses": [{"name": "c", "restartCount": 0, **spec.pop("st", {})}]}
    return {"metadata": {"name": name, "namespace": ns, "labels": {"app": "web"}}, "spec": {"containers": [c], **spec}, "status": st}

def test_runtime_alerts():
    seen = lambda p: {r for _, r, _ in rt.look(p)}
    assert seen(pod()) == set()
    assert seen(pod(st={"state": {"waiting": {"reason": "CrashLoopBackOff"}}, "restartCount": 9, "lastState": {"terminated": {"reason": "OOMKilled"}}})) == {"RUN-STUCK", "RUN-RESTARTS", "RUN-OUT-OF-MEMORY"}
    assert seen(pod(hostNetwork=True, volumes=[{"hostPath": {"path": "/"}}], c={"image": "x", "securityContext": {"privileged": True}, "resources": {}})) == {"RUN-ON-NODE", "RUN-NODE-DISK", "RUN-PRIVILEGED", "RUN-AS-ROOT", "RUN-LATEST", "RUN-NO-LIMIT"}
    s = rt.summary([pod(c={"env": [{"name": "DB_PASSWORD", "value": "topsecret"}]}), pod("web-2"), pod("x", ns="kube-system")])
    assert len(s) == 1 and s[0]["pods"] == s[0]["ready"] == 2 and "topsecret" not in json.dumps(s) and s[0]["alerts"][0]["rule"] == "RUN-OPEN-SECRET"

def test_runtime_door_log_and_explain(m):
    m.runtime_door = "r" * 32
    send = lambda apps, key="r": m.handle("POST", "/internal/runtime/report", {"Authorization": "Bearer " + key * 32}, json.dumps({"apps": apps}).encode())[0]
    bad = rt.summary([pod(c={"securityContext": {"privileged": True}})])
    assert send(bad, "t") == 401 and m.handle("GET", "/internal/next", {"Authorization": "Bearer " + "r" * 32}, b"")[0] == 401
    assert send(bad) == 200 and send(bad) == 200 and send(rt.summary([pod()])) == 200
    boss = Client(m, "boss")
    acts = [e["action"] for e in boss("events")[1]["events"]]
    assert acts.count("new alert") == 1 and acts.count("alert is gone") == 1
    assert Client(m, "dev")("runtime")[0] == 403
    boss("runtime/explain", {})
    for _ in range(50):
        if boss("runtime")[1]["say"]:
            break
        time.sleep(0.05)
    assert "Runtime" in boss("runtime")[1]["say"]["text"]

def test_overview(m):
    assert len(Client(m, "dev")("overview")[1]["steps"]) == 8
    finish(m, SAMPLE); finish(m, BAD, who="ann")
    o = Client(m, "boss")("overview")[1]
    assert (o["waiting"], o["checks"], o["found"], o["fixed"]) == (2, 2, 24, 23) and o["chart"][-1]["left"] == 1
    assert {s["name"]: s["state"] for s in o["steps"]}["Code"] == "open"
    assert Client(m, "dev")("overview")[1]["checks"] == 1

def test_company_mode_covers_pull_requests(m, door):
    boss, ann = Client(m, "boss"), Client(m, "ann")
    boss("settings", {"self_approval": True})
    mine = finish(m, CLEAN, who="ann")
    assert ann(f"runs/{mine}")[1]["may_approve"]
    assert ann("settings", {"self_approval": True})[0] == 403
    boss("settings", {"self_approval": False})
    assert not ann(f"runs/{mine}")[1]["may_approve"] and ann(f"runs/{mine}/decision", {"approve": True})[0] == 403
    rid = m.pr_arrived({"repo": "o/r", "number": 1, "sha": "c", "author": "Ann-GH", "title": "t", "files": CLEAN})
    m.work_once(); m.watched(rid, watcher.report(m.next_to_watch()))
    assert ann(f"runs/{rid}/decision", {"approve": True})[0] == 403                  # her own Pull Request
    assert "link your GitHub name" in boss(f"runs/{rid}/decision", {"approve": True})[1]["error"]
    boss("users/boss", {"do": "github", "value": "@the-boss"})
    assert boss(f"runs/{rid}/decision", {"approve": True})[0] == 200

def test_people(m):
    boss, dev = Client(m, "boss"), Client(m, "dev")
    assert dev("users/ann", {"do": "remove"})[0] == 403
    assert boss("users/boss", {"do": "remove"})[0] == 409 and boss("users/boss", {"do": "role", "value": "developer"})[0] == 409
    assert boss("users/dev", {"do": "role", "value": "king"})[0] == 400
    assert boss("users/dev", {"do": "password", "value": "another-password"})[0] == 200 and dev("runs")[0] == 401
    assert Client(m)("login", {"name": "dev", "password": "another-password"})[0] == 200
    ann = Client(m, "ann")
    assert ann("password", {"old": "wrong", "new": "x" * 12})[0] == 401 and ann("password", {"old": PW, "new": "x" * 12})[0] == 200 and ann("runs")[0] == 200
    boss("users/ann", {"do": "remove"})
    assert ann("runs")[0] == 401 and "another-password" not in json.dumps(boss("events")[1])

def test_backup_and_restore(m, tmp_path, monkeypatch):
    boss = Client(m, "boss"); finish(m, CLEAN)
    assert boss("backup")[0] == 404 and boss("backup", {})[0] == 200
    b = boss("backup")[1]
    (tmp_path / "x.db").write_bytes(base64.b64decode(b["base64"]))
    assert sqlite3.connect(tmp_path / "x.db").execute("SELECT COUNT(*) FROM runs").fetchone()[0] == 1
    assert Client(m, "ann")("backup")[0] == 403
    finish(m, CLEAN)
    monkeypatch.setenv("GUARDIAN_RESTORE", b["name"])
    assert len(Client(mg.Manager(tmp_path), "boss")("runs")[1]["runs"]) == 1
    m3 = mg.Manager(tmp_path); finish(m3, CLEAN)
    assert len(Client(mg.Manager(tmp_path), "boss")("runs")[1]["runs"]) == 2            # restored once, not at every start
    monkeypatch.setenv("GUARDIAN_RESTORE", "nope.db")
    with pytest.raises(SystemExit):
        mg.Manager(tmp_path)

@pytest.mark.skipif(not shutil.which("openssl"), reason="needs openssl")
def test_https(tmp_path):
    import os
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                    "-keyout", str(tmp_path / "tls.key"), "-out", str(tmp_path / "tls.crt")], check=True, capture_output=True)
    p = subprocess.Popen([sys.executable, str(pathlib.Path(mg.__file__).parent / "server.py")], stdout=subprocess.PIPE, text=True,
                         env={**os.environ, "DATA_DIR": str(tmp_path / "d"), "TLS_DIR": str(tmp_path), "PORT": "18555", "TLS_PORT": "18556", "PYTHONUNBUFFERED": "1"})
    try:
        code = ""
        for line in p.stdout:
            code = line.split(": ")[-1].strip() if "Setup code" in line else code
            if "on http" in line:
                break
        safe = ssl.create_default_context(cafile=str(tmp_path / "tls.crt"))
        req = urllib.request.Request("https://localhost:18556/api/setup", data=json.dumps({"code": code, "name": "jo", "password": PW}).encode(), headers={"X-Guardian": "1"})
        with urllib.request.urlopen(req, context=safe, timeout=10) as r:
            assert "Secure" in r.headers["Set-Cookie"]
        assert urllib.request.urlopen("http://localhost:18555/healthz", timeout=10).status == 200
        with pytest.raises(urllib.error.HTTPError) as e:
            urllib.request.urlopen("http://localhost:18555/", timeout=10)
        assert e.value.code == 403
    finally:
        p.terminate(); p.wait(15)
