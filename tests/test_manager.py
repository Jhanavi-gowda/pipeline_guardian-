import json, sqlite3, pathlib

import pytest

import guardian as g
import manager as mg
import watcher

PW = "a-long-password"
CLEAN = {"a.sh": "#!/usr/bin/env bash\nset -euo pipefail\necho hi\n"}
BAD = {"a.sh": "#!/usr/bin/env bash\nset -euo pipefail\neval \"$1\"\n"}
SAMPLE = g.load_folder(pathlib.Path(mg.__file__).parent / "sample_app")

class Client:
    """Talks to the Manager the way a browser does."""
    def __init__(self, m, name=None):
        self.m, self.cookie = m, ""
        if name:
            assert self("login", {"name": name, "password": PW})[0] == 200
    def __call__(self, path, body=None, **headers):
        h = {"Cookie": self.cookie, "X-Guardian": "1", **headers}
        code, data, cookie = self.m.handle("GET" if body is None else "POST", "/api/" + path, h, json.dumps(body).encode())
        if cookie:
            self.cookie = cookie.split(";")[0]
        return code, data

@pytest.fixture
def m(tmp_path, monkeypatch):
    monkeypatch.setattr(g, "RETRY_WAIT", 0)
    monkeypatch.setattr(g, "DRY_RUN", True)
    m = mg.Manager(tmp_path, token="t" * 32)
    assert Client(m)("setup", {"code": m.setup_code, "name": "Boss", "password": PW})[0] == 200
    m.add_user("dev", PW, "developer")
    m.add_user("ann", PW, "approver")
    return m

def finish(m, files, who="dev"):
    rid = m.submit(who, files, True)
    m.work_once()
    run = m.next_to_watch()
    m.watched(rid, watcher.report(run))
    return rid

def test_setup_only_once_and_needs_code(tmp_path):
    m = mg.Manager(tmp_path)
    c = Client(m)
    assert c("setup", {"code": "wrong", "name": "x1", "password": PW})[0] == 401
    assert c("setup", {"code": m.setup_code, "name": "x1", "password": "short"})[0] == 400
    assert c("setup", {"code": m.setup_code, "name": "x1", "password": PW})[0] == 200
    assert c("setup", {"code": "", "name": "x2", "password": PW})[0] == 409

def test_sign_in_rules(m):
    c = Client(m)
    assert c("runs")[0] == 401
    for _ in range(5):
        assert c("login", {"name": "dev", "password": "nope"})[0] == 401
    assert c("login", {"name": "dev", "password": PW})[0] == 429          # locked for a while
    assert c("login", {"name": "ann", "password": PW}, **{"X-Guardian": ""})[0] == 403
    assert PW not in str([dict(r) for r in m.db.execute("SELECT * FROM users")])
    a = Client(m, "ann"); old = a.cookie
    a("logout", {}); a.cookie = old
    assert a("runs")[0] == 401

def test_full_path_to_approval(m):
    rid = finish(m, SAMPLE)
    dev, ann = Client(m, "dev"), Client(m, "ann")
    r = ann(f"runs/{rid}")[1]
    assert (r["status"], r["found"], r["left"], r["watch"]["alarms"], r["blockers"]) == ("waiting", 23, 0, [], [])
    assert "demo-password-123" not in r["diff"]
    assert dev(f"runs/{rid}/decision", {"approve": True})[0] == 403
    code, human = ann(f"runs/{rid}/decision", {"approve": True})
    assert code == 200 and human["by"] == "ann" and human["what"] == "the fixed version" and not human["exception"]
    assert ann(f"runs/{rid}/decision", {"approve": False})[0] == 409      # decided once, stays decided

def test_open_problems_need_admin_and_reason(m):
    rid = finish(m, BAD)                                                   # practice mode has no fix for this
    ann, boss = Client(m, "ann"), Client(m, "boss")
    assert ann(f"runs/{rid}")[1]["blockers"]
    assert ann(f"runs/{rid}/decision", {"approve": True, "reason": "I say so, really"})[0] == 403
    assert boss(f"runs/{rid}/decision", {"approve": True})[0] == 400
    assert boss(f"runs/{rid}/decision", {"approve": True, "reason": "test server only"})[1]["exception"]

def test_no_self_approval_and_no_peeking(m):
    rid = finish(m, CLEAN, who="ann")
    assert Client(m, "ann")(f"runs/{rid}/decision", {"approve": True})[0] == 403
    assert Client(m, "dev")(f"runs/{rid}")[0] == 404
    assert Client(m, "dev")("runs")[1]["runs"] == []
    assert Client(m, "dev")("events")[0] == 403 and Client(m, "ann")("users")[0] == 403

def test_nothing_approved_without_watcher(m):
    rid = m.submit("dev", CLEAN, True)
    m.work_once()
    assert Client(m, "boss")(f"runs/{rid}/decision", {"approve": True, "reason": "please let me"})[0] == 409

def test_internal_door_needs_token(m):
    assert m.handle("GET", "/internal/next", {}, b"")[0] == 401
    assert m.handle("GET", "/internal/next", {"Authorization": "Bearer " + "t" * 32}, b"")[0] == 200
    m.token = ""
    assert m.handle("GET", "/internal/next", {"Authorization": "Bearer "}, b"")[0] == 401

def test_watcher_catches_lies(m):
    m.submit("dev", BAD, True); m.work_once()
    run = m.next_to_watch()
    levels = lambda r: [a["level"] for a in watcher.check(r)]
    assert "HIGH" not in levels(run) and "MEDIUM" in levels(run)            # approver said APPROVE, wrongly
    lie = json.loads(json.dumps(run)); lie["result"]["before"] = lie["result"]["after"] = []
    assert levels(lie).count("HIGH") == 2
    lazy = json.loads(json.dumps(run)); lazy["result"]["audit"] = [e for e in lazy["result"]["audit"] if e.get("agent") != "reviewer"]
    assert any("reviewer agent never answered" in a["text"] for a in watcher.check(lazy))

def test_failing_agent_is_retried_then_reported(m, monkeypatch):
    real, calls = g._call_llm_raw, []
    def flaky(role, *a):
        calls.append(role)
        if role == "triage" and calls.count("triage") < 3:
            raise RuntimeError("busy sk-secret123")
        return real(role, *a)
    monkeypatch.setattr(g, "_call_llm_raw", flaky)
    rid = finish(m, SAMPLE)
    r = Client(m, "ann")(f"runs/{rid}")[1]
    assert r["watch"]["alarms"] == [{"level": "LOW", "text": "Needed more than one try: triage."}]
    assert "secret123" not in json.dumps(r["audit"])
    monkeypatch.setattr(g, "_call_llm_raw", lambda *a: (_ for _ in ()).throw(RuntimeError("down")))
    rid = m.submit("dev", BAD, True); m.work_once()
    assert m.run_row(rid)["status"] == "failed"

def test_manager_can_ask_for_one_more_try(m, monkeypatch):
    real, fixes, briefs = g._call_llm_raw, [], []
    def fake(role, system, msg, *a):
        if role == "fixer":
            fixes.append(msg)
            return g.pack_files({"a.sh": CLEAN["a.sh"]}) if "ADVICE FROM THE MANAGER" in msg else "nothing"
        if role == "manager":
            briefs.append(1)
            return "NEXT: REDO FIXER\nRemove eval." if len(briefs) == 1 else "NEXT: DONE\nFixed."
        return real(role, system, msg, *a)
    monkeypatch.setattr(g, "_call_llm_raw", fake)
    rid = finish(m, BAD)
    r = Client(m, "ann")(f"runs/{rid}")[1]
    assert r["left"] == 0 and r["brief"] == "Fixed." and len(fixes) == 3

def test_restart_keeps_records_and_log_shows_tampering(m, tmp_path):
    rid = finish(m, CLEAN)
    waiting = m.submit("dev", CLEAN, True)
    m.db.execute("UPDATE runs SET status='running', tries=1 WHERE id=?", (waiting,))
    m2 = mg.Manager(tmp_path)
    assert m2.setup_code is None and m2.run_row(rid)["status"] == "waiting" and m2.run_row(waiting)["status"] == "queued"
    assert m2.log_is_intact()
    m2.db.execute("UPDATE events SET who='someone' WHERE id=2")
    assert not m2.log_is_intact()

def test_bad_requests(m):
    ann = Client(m, "ann")
    assert ann("runs", {"files": {"../x.sh": "a", "notes.txt": "b"}})[0] == 400
    assert ann("runs", {"files": 3})[0] == 400
    assert ann("runs", {"files": CLEAN, "practice": False})[0] == 400       # no key set
    assert m.handle("POST", "/api/login", {"X-Guardian": "1"}, b"junk")[0] == 400
    assert m.handle("POST", "/api/login", {"X-Guardian": "1"}, b"[]")[0] == 400
