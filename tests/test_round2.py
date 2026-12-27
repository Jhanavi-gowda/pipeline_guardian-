"""Dependency, Secrets and GitHub agents. GitHub and OSV are small fake servers here, so no internet is needed."""
import json, pathlib, sqlite3, subprocess, sys, threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

import depcheck, github_agent as gh, guardian as g, history, manager as mg, stages, watcher
from test_manager import BAD, CLEAN, PW, Client, finish, m      # noqa: F401  (m is a fixture)

AWS = "AKIA" + "IOSFODNN7EXAMPLE"
GHSA = {"id": "GHSA-x84v-xcm2-53pg", "aliases": ["CVE-2018-18074", "PYSEC-2018-28"], "summary": "Leaks passwords", "database_specific": {"severity": "HIGH"},
        "affected": [{"package": {"name": "requests", "ecosystem": "PyPI"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.20.0"}]}]}]}

@pytest.fixture
def fake():
    """A fake web server. fake.answers maps 'METHOD /path' to JSON, bytes or an error number. fake.calls keeps what was asked."""
    class S: answers, calls = {}, []
    s = S(); s.answers, s.calls = {}, []
    class H(BaseHTTPRequestHandler):
        def go(self):
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            s.calls.append((self.command, self.path, json.loads(body) if body else None, self.headers.get("Authorization")))
            a = s.answers.get(f"{self.command} {self.path}", s.answers.get(f"{self.command} {self.path.split('?')[0]}", 404))
            a = a(json.loads(body)) if callable(a) else a
            data = a if isinstance(a, bytes) else json.dumps(a).encode()
            self.send_response(a if isinstance(a, int) else 200); self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
        do_GET = do_POST = do_PATCH = go
        def log_message(self, *a): pass
    srv = HTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
    s.url = f"http://127.0.0.1:{srv.server_port}"
    yield s
    srv.shutdown()

@pytest.fixture
def osv(fake, monkeypatch):
    monkeypatch.setattr(depcheck, "OSV", fake.url)
    fake.answers["POST /querybatch"] = lambda b: {"results": [{"vulns": [{"id": "PYSEC-2018-28"}, {"id": GHSA["id"]}]} if q["package"]["name"] == "requests" and q["version"] == "2.19.0" else {} for q in b["queries"]]}
    fake.answers["GET /vulns/" + GHSA["id"]] = GHSA
    fake.answers["GET /vulns/PYSEC-2018-28"] = {"id": "PYSEC-2018-28", "aliases": ["CVE-2018-18074"]}
    return fake

@pytest.fixture
def door(m):
    m.github_door = "d" * 32
    m.change_person("boss", "ann", {"do": "github", "value": "ann-gh"})
    def call(path, body=None):
        code, data, _ = m.handle("GET" if body is None else "POST", path, {"Authorization": "Bearer " + m.github_door}, json.dumps(body or {}).encode())
        assert code == 200, data
        return data
    return call

def test_read_requirements_and_lock_files():
    pk, f = depcheck.parse({"requirements.txt": "# hi\nRequests[socks]==2.19.0 ; python_version > '3'  # why\nflask>=2\n-r other.txt\ngit+https://x.io/a.git\nb==1.0 \\\n  --hash=sha256:aa\n",
                            "web/package-lock.json": json.dumps({"packages": {"": {"version": "9"}, "node_modules/a": {"version": "1.0.0"}, "node_modules/a/node_modules/@s/b": {"version": "2.0.0"}}}),
                            "old/package-lock.json": json.dumps({"dependencies": {"c": {"version": "3.0.0", "dependencies": {"d": {"version": "4.0.0"}}}}}),
                            "app/package.json": '{"dependencies": {"x": "^1"}}', "web/package.json": '{"dependencies": {"a": "^1"}}', "bad/package.json": "{"})
    assert set(pk) == {("PyPI", "requests", "2.19.0"), ("PyPI", "b", "1.0"), ("npm", "a", "1.0.0"), ("npm", "@s/b", "2.0.0"), ("npm", "c", "3.0.0"), ("npm", "d", "4.0.0")}
    assert sorted(x["rule"] for x in f) == ["DEP-NO-LOCK", "DEP-NO-VERSION", "DEP-UNKNOWN", "DEP-UNREADABLE"]

def test_known_hole_is_found_once_with_its_fix(osv):
    d = depcheck.check({"requirements.txt": "requests==2.19.0\nidna==3.7\n"})
    assert d["checked"] == 2 and d["error"] is None and len(d["findings"]) == 1
    assert (d["findings"][0]["rule"], d["findings"][0]["severity"], d["findings"][0]["fix"]) == ("CVE-2018-18074", "HIGH", "Use 2.20.0 or newer")

def test_library_holes_block_and_no_answer_blocks_too(m, osv):
    boss = Client(m, "boss")
    r = boss(f"runs/{finish(m, {'requirements.txt': 'requests==2.19.0'})}")[1]
    assert r["blockers"] == ["1 serious problem(s) in the libraries it uses."] and not [a for a in r["watch"]["alarms"] if a["level"] == "HIGH"]
    assert boss(f"runs/{finish(m, {'requirements.txt': 'idna==3.7'})}")[1]["blockers"] == []
    osv.answers.clear()
    assert "could not be checked" in boss(f"runs/{finish(m, {'requirements.txt': 'idna==3.7'})}")[1]["blockers"][0]

def make_repo(folder):
    git = lambda *a: subprocess.run(["git", "-C", str(folder), "-c", "user.name=t", "-c", "user.email=t@t", *a], check=True, capture_output=True)
    folder.mkdir(parents=True); git("init", "-qb", "main")
    def commit(files):
        for n, t in files.items():
            (folder / n).parent.mkdir(exist_ok=True); (folder / n).write_text(t)
        git("add", "-A"); git("commit", "-qm", "x")
    commit({"conf.py": f'KEY = "{AWS}"\npassword = "hunter2hunter2"\nTOKEN = os.environ["T"]\npassword = "changeme"\n', "tests/a.py": 'password = "only-in-tests"\n'})
    commit({"conf.py": 'password = "hunter2hunter2"\n', "a.sh": CLEAN["a.sh"], ".guardianignore": "tests/\n"})
    commit({"notes.md": "++ b/tests/trick\nurl = postgres://bob:s3cretpw@db/x\n"})
    return folder

def test_old_secrets_are_found_and_never_shown(tmp_path):
    repo = make_repo(tmp_path / "o" / "r")
    found, notes = history.scan(repo, ["tests/"], (repo / "conf.py").read_text())
    assert notes == [] and {(f["kind"], f["still_there"]) for f in found} == {("AWS key", False), ("Password or secret", True), ("Password in a web address", False)}
    text = json.dumps(found)
    assert AWS not in text and "hunter2" not in text and "s3cretpw" not in text and "tests/" not in text

def test_repo_check_from_button_to_report(m, door, tmp_path, monkeypatch):
    make_repo(tmp_path / "o" / "r"); monkeypatch.setattr(gh, "WEB", f"file://{tmp_path}")
    boss = Client(m, "boss")
    assert boss("repos", {"url": "https://github.com/o/r"})[0] == 503            # the agent has not called yet
    door("/internal/github/known")
    assert boss("repos", {"url": "https://evil.io/o/r"})[0] == 400 and boss("repos", {"url": "https://github.com/o/r", "branch": "--upload-pack=x"})[0] == 400
    rid = boss("repos", {"url": "https://github.com/o/r"})[1]["id"]
    job = door("/internal/github/next")["job"]
    door(f"/internal/github/repo/{rid}", gh.check_repo(job))
    m.work_once(); m.watched(rid, watcher.report(m.next_to_watch()))
    r = boss(f"runs/{rid}")[1]
    assert r["status"] == "waiting" and r["found"] == 1 and len(r["extra"]["secrets"]) == 3 and r["extra"]["commits"] == 3 and r["extra"]["left_out"] == ["tests/a.py"]
    assert any("in old commits" in b for b in r["blockers"]) and not [a for a in r["watch"]["alarms"] if a["level"] == "HIGH"]
    rep = boss(f"runs/{rid}/report")[1]["text"]
    assert "AWS key" in rep and AWS not in rep and "hunter2" not in rep
    rid = boss("repos", {"url": "github.com/o/none"})[1]["id"]
    with pytest.raises(ValueError):
        gh.check_repo(door("/internal/github/next")["job"])
    door(f"/internal/github/repo/{rid}", {"error": "nope"})
    assert boss(f"runs/{rid}")[1]["status"] == "failed"

def pull(sha, author="Stranger"):
    return {"number": 7, "title": "Add | thing", "head": {"sha": sha}, "base": {"sha": "base0"}, "user": {"login": author}}

@pytest.fixture
def hub(fake, monkeypatch):
    for k, v in {"API": fake.url, "RAW": fake.url + "/raw", "REPOS": ["o/r"], "TOKEN": "tok", "AI_FOR": {"owner"}}.items():
        monkeypatch.setattr(gh, k, v)
    fake.answers.update({"GET /repos/o/r/pulls": [pull("aaa1")], "GET /repos/o/r/contents/.guardianignore": b"docs/\n",
        "GET /repos/o/r/pulls/7/files": [{"filename": n, "status": s} for n, s in (("a.sh", "added"), ("gone.sh", "removed"), ("docs/x.sh", "added"), ("pic.png", "added"))],
        "GET /repos/o/r/contents/a.sh": BAD["a.sh"].encode(), "GET /repos/o/r/issues/7/comments": [],
        "POST /repos/o/r/issues/7/comments": {"id": 55}, "PATCH /repos/o/r/issues/comments/55": {"id": 55},
        **{f"POST /repos/o/r/statuses/{s}": {} for s in ("aaa1", "bbb2")}})
    return fake

def test_pull_request_from_start_to_answer(m, door, hub):
    known = set()
    gh.look_for_prs(door, known); gh.look_for_prs(door, known)
    assert len(m.pr_runs()) == 1 and door("/internal/github/known")["known"] == ["o/r#7@aaa1"]
    rid = m.pr_runs()[0]["id"]
    run = m.run_row(rid)
    assert list(run["files"]) == ["a.sh"] and run["practice"] == 1 and run["extra"]["left_out"] == ["docs/x.sh"]
    m.work_once(); m.watched(rid, watcher.report(m.next_to_watch()))
    gh.tell_github(door); gh.tell_github(door)
    posts = [c for c in hub.calls if c[0] in ("POST", "PATCH")]
    assert [p[1] for p in posts] == ["/repos/o/r/statuses/aaa1", "/repos/o/r/issues/7/comments"]          # told once, not twice
    assert posts[0][2]["state"] == "pending" and "SH-EVAL" in posts[1][2]["body"] and posts[0][3] == "Bearer tok"
    # a new push: the old check can no longer be approved, and the same comment is updated
    hub.answers["GET /repos/o/r/pulls"] = [pull("bbb2")]; hub.answers["GET /repos/o/r/contents/a.sh"] = CLEAN["a.sh"].encode()
    gh.look_for_prs(door, known)
    ann = Client(m, "ann")
    assert ann(f"runs/{rid}/decision", {"approve": False, "reason": "not good enough"})[0] == 409 and ann(f"runs/{rid}")[1]["status"] == "replaced"
    new = m.pr_runs()[0]["id"]
    m.work_once(); m.watched(new, watcher.report(m.next_to_watch()))
    assert ann(f"runs/{new}/decision", {"approve": True})[0] == 200
    hub.calls.clear(); gh.tell_github(door)
    assert [(c[0], (c[2] or {}).get("state")) for c in hub.calls] == [("POST", "success"), ("PATCH", None)]

def test_pr_cannot_hide_files_or_shout_at_people(m, door, hub):
    hub.answers["GET /repos/o/r/pulls/7/files"] = [{"filename": f"{i}.sh", "status": "added"} for i in range(42)] + [{"filename": ".guardianignore", "status": "modified"}]
    hub.answers.update({f"GET /repos/o/r/contents/{i}.sh": CLEAN["a.sh"].encode() for i in range(42)})
    gh.look_for_prs(door, set())
    rid = m.pr_runs()[0]["id"]; m.work_once(); m.watched(rid, watcher.report(m.next_to_watch()))
    assert len(Client(m, "ann")(f"runs/{rid}")[1]["blockers"]) == 2
    Client(m, "ann")(f"runs/{rid}/decision", {"approve": False, "reason": "@everyone <b>look</b> [x](y)"})
    text = m.outbox()[0]["comment"]
    assert "@everyone" not in text and "<b>" not in text and "[x](y)" not in text

def test_approving_the_fix_does_not_make_the_pr_green(m, door):
    rid = m.pr_arrived({"repo": "o/r", "number": 1, "sha": "c", "author": "a", "title": "t", "files": g.load_folder(pathlib.Path(mg.__file__).parent / "sample_app")})
    m.work_once(); m.watched(rid, watcher.report(m.next_to_watch()))
    assert Client(m, "ann")(f"runs/{rid}/decision", {"approve": True})[0] == 200
    msg = m.outbox()[0]
    assert msg["state"] == "failure" and "suggested fix" in msg["description"] and "demo-password-123" not in msg["comment"]

def test_doors_are_separate(m):
    m.github_door = "d" * 32
    ask = lambda path, key: m.handle("GET", path, {"Authorization": "Bearer " + key * 32}, b"")[0]
    assert ask("/internal/github/next", "d") == 200 and ask("/internal/github/next", "t") == 401 and ask("/internal/next", "d") == 401

def test_reject_needs_reason_and_export(m):
    rid = finish(m, CLEAN); ann, dev = Client(m, "ann"), Client(m, "dev")
    assert ann(f"runs/{rid}/decision", {"approve": False})[0] == 400
    assert ann(f"runs/{rid}/decision", {"approve": False, "reason": "=1+1 is a formula"})[0] == 200
    csv = ann("export")[1]["text"]
    assert "'=1+1" in csv and "ann" in csv and "1+1" in dev(f"runs/{rid}/report")[1]["text"]
    assert Client(m, "dev")("export")[1]["text"].count("\n") == 2
    other = finish(m, CLEAN, who="ann")
    assert dev(f"runs/{other}/report")[0] == 404

def test_second_try_keeps_the_first_fix(monkeypatch):
    files, answers = {"a.sh": BAD["a.sh"], "b.sh": BAD["a.sh"]}, [{"a.sh": CLEAN["a.sh"]}, {"b.sh": CLEAN["a.sh"]}]
    monkeypatch.setattr(g, "_call_llm_raw", lambda role, *a: g.pack_files(answers.pop(0)) if role == "fixer" else "DECISION: APPROVE")
    assert g.run_pipeline(files)["after"] == []

def test_ai_sees_only_files_with_problems(monkeypatch):
    seen = []
    monkeypatch.setattr(g, "_call_llm_raw", lambda role, s, msg, *a: seen.append(msg) or "DECISION: APPROVE")
    g.run_pipeline({"bad.sh": BAD["a.sh"], "private.py": "x = 'nothing to see'\n"})
    assert not any("nothing to see" in s for s in seen)

def test_database_from_round_1_still_opens(tmp_path, monkeypatch):
    monkeypatch.setattr(g, "DRY_RUN", True)
    db = sqlite3.connect(tmp_path / "guardian.db")
    db.executescript("""CREATE TABLE users(name TEXT PRIMARY KEY, hash TEXT, role TEXT, created TEXT);
      CREATE TABLE runs(id INTEGER PRIMARY KEY AUTOINCREMENT, submitter TEXT, title TEXT, created TEXT, practice INTEGER, status TEXT, tries INTEGER DEFAULT 0, files TEXT, result TEXT, watch TEXT, human TEXT);""")
    r = g.run_pipeline(CLEAN) | {"brief": "ok", "audit": []}
    db.execute("INSERT INTO users VALUES('jo',?,'admin','x')", (mg.hash_password(PW),))
    db.execute("INSERT INTO runs(submitter,title,created,practice,status,files,result,watch) VALUES('jo','old','2026-12-27T13:14:27Z',0,'waiting',?,?,?)", (json.dumps(CLEAN), json.dumps(r), '{"alarms": [], "note": ""}'))
    db.commit(); db.close()
    m = mg.Manager(tmp_path); jo = Client(m, "jo")
    assert jo("runs/1")[1]["source"] == {"kind": "files"} and jo("runs/1/report")[0] == 200 and jo("agents")[0] == 200 and "old" in jo("export")[1]["text"]
    assert jo("runs/1/decision", {"approve": False, "reason": "just a test here"})[0] == 200

def test_check_pr_script(tmp_path):
    repo = tmp_path / "r"; repo.mkdir()
    git = lambda *a: subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t", *a], check=True, capture_output=True, text=True).stdout.strip()
    git("init", "-qb", "main"); (repo / "old.sh").write_text(BAD["a.sh"]); git("add", "-A"); git("commit", "-qm", "1"); base = git("rev-parse", "HEAD")
    script = pathlib.Path(mg.__file__).parent / "scripts/check_pr.sh"
    import os
    def check(name, text):
        (repo / name).parent.mkdir(exist_ok=True); (repo / name).write_text(text); git("add", "-A"); git("commit", "-qm", name)
        return subprocess.run(["bash", str(script), str(repo), base, str(tmp_path / "out")], capture_output=True, text=True,
                              env={**os.environ, "GUARDIAN_DRY_RUN": "1", "PATH": f"{pathlib.Path(sys.executable).parent}:{os.environ['PATH']}"})
    assert check("readme.md", "hi").returncode == 0
    assert check("sample_app/bad file.sh", BAD["a.sh"]).returncode == 0              # on the ignore list
    r = check("new one.sh", BAD["a.sh"])
    assert r.returncode == 1 and "new one.sh" in r.stdout and "old.sh" not in r.stdout
