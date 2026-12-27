"""The MANAGER agent and its records.
It keeps the queue of code changes, runs the agents, waits for the Watcher, and then waits for a human.
Nothing is ever approved by an AI: only decide() can approve, and it needs a signed-in person."""
import contextlib, csv, hashlib, hmac, io, json, os, pathlib, re, secrets, signal, sqlite3, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import depcheck, guardian

HERE = pathlib.Path(__file__).parent
MAX_BODY, MAX_FILES = 1_000_000, 40
MAX_INTERNAL = 5_000_000                       # the GitHub agent may send whole repos
SESSION_HOURS = 8
ROLES = ("developer", "approver", "admin")     # developer: submit. approver: also decide. admin: also add people.
AI_LOCK = threading.Lock()                     # guardian.py keeps global state, so one run at a time

def now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()

def hash_password(password, salt=None):
    salt = salt or secrets.token_hex(16)
    return salt + ":" + hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=2**14, r=8, p=1).hex()

NOBODY = hash_password(secrets.token_hex(8))   # checked for unknown names, so they take as long as real ones

class Problem(Exception):
    """An error we show to the person."""
    def __init__(self, code, text):
        self.code, self.text = code, text

def clean_files(raw, limit=MAX_FILES):
    """Keep only safe file names and text we know how to check."""
    out = {}
    for name, text in raw.items():
        name = str(name).replace("\\", "/").lstrip("/")
        if ".." in name.split("/") or not isinstance(text, str) or not guardian.is_wanted(name, text):
            continue
        out[name[:200]] = text
    if not out:
        raise Problem(400, "No bash, Python, YAML, Terraform or Dockerfile files found.")
    if len(out) > limit:
        raise Problem(400, f"Too many files ({len(out)}). The limit is {limit}.")
    return out

class Manager:
    def __init__(self, data_dir, token="", self_approval=False, github_door=""):
        self.token, self.self_approval, self.github_door = token, self_approval, github_door
        self.lock, self.wake = threading.RLock(), threading.Event()
        self.fails, self.watcher_seen, self.github_seen = {}, 0, 0
        folder = pathlib.Path(data_dir)
        try:
            folder.mkdir(parents=True, exist_ok=True)
            self.db = sqlite3.connect(folder / "guardian.db", check_same_thread=False, isolation_level=None)
            self.db.row_factory = sqlite3.Row
            self.db.executescript("""
              CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY, hash TEXT, role TEXT, created TEXT);
              CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY, name TEXT, expires REAL);
              CREATE TABLE IF NOT EXISTS runs(id INTEGER PRIMARY KEY AUTOINCREMENT, submitter TEXT, title TEXT, created TEXT,
                practice INTEGER, status TEXT, tries INTEGER DEFAULT 0, files TEXT, result TEXT, watch TEXT, human TEXT);
              CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY AUTOINCREMENT, time TEXT, who TEXT, action TEXT,
                detail TEXT, prev TEXT, hash TEXT);""")
            # Older databases do not have these columns yet. Adding them keeps all old records.
            have = {c["name"] for c in self.db.execute("PRAGMA table_info(runs)")}
            for column, change in (("source", "ALTER TABLE runs ADD COLUMN source TEXT"), ("extra", "ALTER TABLE runs ADD COLUMN extra TEXT"),
                                   ("told", "ALTER TABLE runs ADD COLUMN told TEXT")):
                if column not in have:
                    self.db.execute(change)
        except (OSError, sqlite3.OperationalError) as e:
            sys.exit(f"Cannot save data in {folder}: {e}. The disk (PersistentVolume) is not writable for user {getattr(os, 'getuid', lambda: '?')()}.")
        # A restart in the middle of a run: put it back in the queue, but not for ever.
        self.db.execute("UPDATE runs SET status='failed', result=? WHERE status='running' AND tries>=3",
                        (json.dumps({"error": "The Manager restarted 3 times during this run."}),))
        self.db.execute("UPDATE runs SET status='queued' WHERE status='running'")
        self.setup_code = None if self.has_users() else secrets.token_hex(6)
        if self.setup_code:
            print(f"FIRST START. Setup code for creating the admin account: {self.setup_code}", flush=True)

    # ---- records -------------------------------------------------------------
    def has_users(self):
        with self.lock:
            return bool(self.db.execute("SELECT 1 FROM users LIMIT 1").fetchone())

    def log(self, who, action, detail=""):
        """Each line holds the fingerprint of the line before, so a changed or deleted line shows up."""
        with self.lock:
            last = self.db.execute("SELECT hash FROM events ORDER BY id DESC LIMIT 1").fetchone()
            prev, t = last["hash"] if last else "", now()
            self.db.execute("INSERT INTO events(time,who,action,detail,prev,hash) VALUES(?,?,?,?,?,?)",
                            (t, who, action, detail, prev, sha(json.dumps([t, who, action, detail, prev]))))

    def log_is_intact(self):
        with self.lock:
            rows = self.db.execute("SELECT * FROM events ORDER BY id").fetchall()
        prev = ""
        for e in rows:
            if e["prev"] != prev or e["hash"] != sha(json.dumps([e["time"], e["who"], e["action"], e["detail"], prev])):
                return False
            prev = e["hash"]
        return True

    def run_row(self, rid):
        with self.lock:
            row = self.db.execute("SELECT * FROM runs WHERE id=?", (rid,)).fetchone()
        if not row:
            raise Problem(404, "No such run.")
        d = dict(row)
        for k in ("files", "result", "watch", "human", "source", "extra", "told"):
            d[k] = json.loads(d[k]) if d[k] else None
        return d

    # ---- people --------------------------------------------------------------
    def add_user(self, name, password, role):
        name = str(name or "").strip().lower()
        if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{1,39}", name):
            raise Problem(400, "The name needs 2 to 40 letters, numbers, dots or dashes.")
        if not isinstance(password, str) or not 10 <= len(password) <= 200:
            raise Problem(400, "The password needs at least 10 characters.")
        if role not in ROLES:
            raise Problem(400, "The role must be developer, approver or admin.")
        with self.lock:
            if self.db.execute("SELECT 1 FROM users WHERE name=?", (name,)).fetchone():
                raise Problem(409, "That name is taken.")
            self.db.execute("INSERT INTO users VALUES(?,?,?,?)", (name, hash_password(password), role, now()))
        return name

    def slow_down(self, key, failed=None):
        """Five wrong tries lock that name for five minutes."""
        with self.lock:
            count, until = self.fails.get(key, (0, 0))
            if failed is None:
                if until > time.time():
                    raise Problem(429, "Too many wrong tries. Wait 5 minutes.")
            elif failed:
                count += 1
                self.fails[key] = (0, time.time() + 300) if count >= 5 else (count, 0)
                if len(self.fails) > 10_000:
                    self.fails.clear()
            else:
                self.fails.pop(key, None)

    def sign_in(self, name, password):
        name, password = str(name or "").strip().lower()[:40], str(password or "")[:200]
        self.slow_down(name)
        with self.lock:
            row = self.db.execute("SELECT * FROM users WHERE name=?", (name,)).fetchone()
        stored = row["hash"] if row else NOBODY
        ok = hmac.compare_digest(hash_password(password, stored.split(":")[0]), stored) and row
        self.slow_down(name, failed=not ok)
        if not ok:
            self.log(name if row else "unknown", "sign-in failed")
            raise Problem(401, "Wrong name or password.")
        self.log(name, "signed in")
        return self.new_session(name)

    def new_session(self, name):
        key = secrets.token_urlsafe(32)
        with self.lock:
            self.db.execute("DELETE FROM sessions WHERE expires<?", (time.time(),))
            self.db.execute("INSERT INTO sessions VALUES(?,?,?)", (sha(key), name, time.time() + SESSION_HOURS * 3600))
        return key

    def who(self, key):
        with self.lock:
            row = self.db.execute("SELECT u.name, u.role FROM sessions s JOIN users u ON u.name=s.name WHERE s.id=? AND s.expires>?",
                                  (sha(key or ""), time.time())).fetchone()
        return dict(row) if row else None

    # ---- the Manager's work --------------------------------------------------
    def add_run(self, who, title, practice, status, files, source, extra=None):
        with self.lock:
            rid = self.db.execute("INSERT INTO runs(submitter,title,created,practice,status,files,source,extra) VALUES(?,?,?,?,?,?,?,?)",
                                  (who, str(title)[:100], now(), int(practice), status, json.dumps(files), json.dumps(source), json.dumps(extra or {}))).lastrowid
        self.wake.set()
        return rid

    def check_can_start(self, practice):
        if not practice and not ai_ready():
            raise Problem(400, "No AI key is set on the server. Tick Practice mode, or add the key.")
        with self.lock:
            waiting = self.db.execute("SELECT COUNT(*) c FROM runs WHERE status IN ('fetching','queued','running')").fetchone()["c"]
        if waiting >= 50:
            raise Problem(429, "The queue is full. Try again in a few minutes.")

    def submit(self, user, files, practice, title=""):
        files = clean_files(files)
        self.check_can_start(practice)
        rid = self.add_run(user, title or "Code check", practice, "queued", files, {"kind": "files"})
        self.log(user, "submitted", f"run {rid}, {len(files)} file(s)" + (", practice" if practice else ""))
        return rid

    def submit_repo(self, user, url, branch, practice):
        """Ask the GitHub agent to fetch a whole public repo with its history."""
        m = re.fullmatch(r"(?:https://)?github\.com/([\w.-]+/[\w.-]+?)(?:\.git)?/?", str(url or "").strip())
        branch = str(branch or "").strip()
        if not m or ".." in m[1]:
            raise Problem(400, "Paste a public GitHub address, like https://github.com/name/repo")
        if branch and not re.fullmatch(r"[A-Za-z0-9][\w./-]{0,100}", branch):
            raise Problem(400, "That branch name does not look right.")
        if not self.github_alive():
            raise Problem(503, "The GitHub agent is not answering. Check the guardian-github pod.")
        self.check_can_start(practice)
        rid = self.add_run(user, "Repo " + m[1], practice, "fetching", {}, {"kind": "repo", "repo": m[1], "branch": branch})
        self.log(user, "asked for a repo check", f"run {rid}, {m[1]}" + (", practice" if practice else ""))
        return rid

    # ---- the GitHub agent's door ---------------------------------------------
    def github_alive(self):
        return time.time() - self.github_seen < 400

    def next_repo(self):
        with self.lock:
            self.db.execute("UPDATE runs SET status='failed', result=? WHERE status='fetching' AND tries>=3",
                            (json.dumps({"error": "The GitHub agent stopped 3 times during this download. The repo may be too big."}),))
            row = self.db.execute("SELECT id FROM runs WHERE status='fetching' ORDER BY id LIMIT 1").fetchone()
            if not row:
                return None
            self.db.execute("UPDATE runs SET tries=tries+1 WHERE id=?", (row["id"],))
        return {"id": row["id"], **self.run_row(row["id"])["source"]}

    @staticmethod
    def clean_extra(d):
        texts = lambda k: [str(x)[:300] for x in d.get(k) or []][:50]
        secrets = [{k: (bool(s.get(k)) if k == "still_there" else str(s.get(k, ""))[:200]) for k in ("kind", "file", "commit", "date", "shown", "still_there")}
                   for s in d.get("secrets") or []][:100]
        return {"secrets": secrets, "notes": texts("notes"), "left_out": texts("left_out"), "commits": int(d.get("commits") or 0)}

    def repo_arrived(self, rid, d):
        extra = self.clean_extra(d)
        try:
            files = clean_files(d.get("files") or {}, 200)
        except Problem:
            files = {}                                    # nothing we can scan, but the history still counts
        status, result = ("failed", json.dumps({"error": str(d["error"])[:300]})) if d.get("error") else ("queued", None)
        with self.lock:
            done = self.db.execute("UPDATE runs SET status=?, result=?, files=?, extra=?, tries=0 WHERE id=? AND status='fetching'",
                                   (status, result, json.dumps(files), json.dumps(extra), rid)).rowcount
        if done:
            self.log("github agent", "could not download the repo" if d.get("error") else "downloaded the repo", f"run {rid}, {len(files)} file(s)")
            self.wake.set()

    def pr_arrived(self, d):
        src = {"kind": "pr", "repo": str(d["repo"])[:200], "number": int(d["number"]), "sha": str(d["sha"])[:64], "author": str(d["author"])[:60]}
        try:
            files = clean_files(d["files"])
        except Problem:
            files = {}
        practice = bool(d.get("practice", True)) or not ai_ready()
        with self.lock:
            for row in self.pr_runs():
                if (row["repo"], row["number"]) == (src["repo"], src["number"]):
                    if row["sha"] == src["sha"]:
                        return row["id"]
                    # A newer version came in: nobody may approve the old one any more.
                    self.db.execute("UPDATE runs SET status='replaced' WHERE id=? AND status IN ('queued','running','watching','waiting')", (row["id"],))
            rid = self.add_run("github:" + src["author"], f"PR #{src['number']}: {d.get('title', '')}", practice, "queued", files, src, self.clean_extra(d))
        self.log("github agent", "found a Pull Request", f"run {rid}, {src['repo']} #{src['number']} by {src['author']}" + (", practice" if practice else ""))
        return rid

    def pr_runs(self):
        with self.lock:
            rows = self.db.execute("SELECT id, status, source, told FROM runs WHERE source LIKE ? ORDER BY id DESC LIMIT 500", ('{"kind": "pr"%',)).fetchall()
        return [{**json.loads(r["source"]), "id": r["id"], "status": r["status"], "told": json.loads(r["told"] or "{}")} for r in rows]

    def outbox(self):
        """Results that GitHub does not know about yet."""
        runs, out = self.pr_runs(), []
        for r in runs:
            if r["status"] not in ("waiting", "approved", "rejected", "failed") or r["told"].get("status") == r["status"]:
                continue
            old = next((x["told"]["comment_id"] for x in runs if (x["repo"], x["number"]) == (r["repo"], r["number"]) and x["told"].get("comment_id")), None)
            state, description, comment = self.pr_message(self.run_row(r["id"]))
            out.append({"id": r["id"], "status": r["status"], "repo": r["repo"], "number": r["number"], "sha": r["sha"], "comment_id": old,
                        "state": state, "description": description, "comment": comment})
        return out[:10]

    def pr_message(self, run):
        """What we write on GitHub. Only facts from plain code: no AI text, and no secrets."""
        if run["status"] == "failed":
            return "error", "The Guardian could not finish this check", "## Pipeline Guardian\n\nThe check could not finish. A person needs to look at the Guardian."
        r, human = run["result"], run["human"] or {}
        same = r["fixed"] == run["files"]
        if run["status"] == "waiting":
            state, line = "pending", "Checked. Waiting for a person to decide."
        elif run["status"] == "rejected":
            state, line = "failure", f"Rejected by {human['by']}. Reason: {human['reason']}"
        elif same:
            state, line = "success", f"Approved by {human['by']}" + (" as an exception." if human.get("exception") else ".")
        else:
            state, line = "failure", f"{human['by']} approved the suggested fix, not this code. Add the fix below and push again."
        safe = lambda t: re.sub(r"([\\`*_\[\]<>|~])", r"\\\1", str(t).replace("\n", " ")).replace("@", "@\u200b")
        rows = [f"| {f['severity']} | {safe(f['file'])} | {f['line'] or 'whole file'} | {f['rule']} | {safe(f['message'])} |" for f in r["before"][:50]]
        rows += [f"| {f['severity']} | {safe(f['file'])} | library | {safe(f['rule'])} | {safe(f['package'])} {safe(f['version'])}: {safe(f['message'])}. {safe(f['fix'])} |"
                 for f in (r.get("deps") or {}).get("findings", [])[:50]]
        text = f"## Pipeline Guardian\n\n**{safe(line)}**\n\n" + ("| Severity | File | Line | Rule | What is wrong |\n|---|---|---|---|---|\n" + "\n".join(rows) if rows else "No problems found.")
        reasons = self.blockers(run)
        if reasons:
            text += "\n\nStill open:\n" + "\n".join("- " + safe(b) for b in reasons)
        diff = guardian.hide_secrets(guardian.diff_text(run["files"], r["fixed"]))
        if diff:
            fence = "`" * max(3, 1 + max(map(len, re.findall("`+", diff)), default=0))
            text += f"\n\n<details><summary>Suggested fix</summary>\n\n{fence}diff\n{diff[:30000]}\n{fence}\n</details>"
        return state, line, text

    def work_once(self):
        """Take the oldest waiting run and send it through all the agents."""
        with self.lock:
            row = self.db.execute("SELECT id FROM runs WHERE status='queued' ORDER BY id LIMIT 1").fetchone()
            if not row:
                return False
            self.db.execute("UPDATE runs SET status='running', tries=tries+1 WHERE id=?", (row["id"],))
        run = self.run_row(row["id"])
        try:
            result, status = self.run_agents(run["files"], bool(run["practice"]), run["extra"] or {}), "watching"
        except Exception as e:
            result, status = {"error": guardian.clean_error(e)}, "failed"
        with self.lock:
            self.db.execute("UPDATE runs SET status=?, result=? WHERE id=? AND status='running'", (status, json.dumps(result), run["id"]))
        self.log("manager", "agents finished" if status == "watching" else "agents failed", f"run {run['id']}")
        return True

    def run_agents(self, files, practice, extra):
        with AI_LOCK:
            guardian.AUDIT.clear()
            guardian.DRY_RUN = practice
            with contextlib.redirect_stdout(io.StringIO()):
                r = guardian.run_pipeline(files)
                r.update(self.other_agents(files, extra))
                brief = self.ask_manager(files, r, extra)
                if brief.startswith("NEXT: REDO FIXER") and r["after"]:      # one more try, never a loop
                    guardian.audit("manager_redo", reason=brief[:300])
                    again = {**r, **guardian.run_pipeline(files, hint=brief)}
                    r = again if len(again["after"]) <= len(r["after"]) else r
                    brief = self.ask_manager(files, r, extra)
            r["brief"] = re.sub(r"^NEXT:.*\n?", "", brief).strip()
            r["audit"] = list(guardian.AUDIT)
        return r

    @staticmethod
    def other_agents(files, extra):
        """The Dependency and Secrets agents. Plain code finds, the AI only explains."""
        out = {"deps": None, "deps_say": "", "secrets_say": ""}
        if any(map(depcheck.is_dep_file, files)):
            d = out["deps"] = depcheck.check(files)
            lines = [f"- [{f['severity']}] {f['package']} {f['version']}: {f['rule']} {f['message']}. {f['fix']}" for f in d["findings"][:60]]
            out["deps_say"] = guardian.call_llm("dependency", guardian.DEPENDENCY, f"CHECKED {d['checked']} LIBRARIES. ERROR: {d['error']}\n" + ("\n".join(lines) or "No known holes."), max_tokens=1500)
        if extra.get("secrets"):
            lines = [f"- {s['kind']} in {s['file']}, commit {s['commit']} of {s['date']}, " + ("still in the code today" if s["still_there"] else "removed later")
                     for s in extra["secrets"][:60]]
            out["secrets_say"] = guardian.call_llm("secrets", guardian.SECRETS, "FOUND IN OLD COMMITS:\n" + "\n".join(lines), max_tokens=1500)
        return out

    @staticmethod
    def ask_manager(files, r, extra):
        return guardian.call_llm("manager", guardian.MANAGER,
            f"FILES: {', '.join(files)}\n\nFOUND:\n{guardian.findings_text(r['before'])}\n\nSTILL THERE AFTER THE FIX:\n"
            f"{guardian.findings_text(r['after'])}\n\nTRIAGE SAID:\n{r['triage']}\n\nREVIEWER SAID:\n{r['review']}\n\n"
            f"APPROVER SAID:\n{r['approver_said']}\n\nDEPENDENCY AGENT SAID:\n{r['deps_say'] or 'not needed'}\n\n"
            f"SECRETS AGENT SAID:\n{r['secrets_say'] or 'not needed'}\n\nNOT CHECKED: {'; '.join(extra.get('notes') or []) or 'nothing'}", max_tokens=1500)

    def work_forever(self):
        while True:
            self.wake.clear()
            try:
                while self.work_once():
                    pass
            except Exception as e:
                print("Manager problem:", guardian.clean_error(e), flush=True)
            self.wake.wait(5)

    # ---- the Watcher's door --------------------------------------------------
    def next_to_watch(self):
        self.watcher_seen = time.time()
        with self.lock:
            row = self.db.execute("SELECT id FROM runs WHERE status='watching' ORDER BY id LIMIT 1").fetchone()
        if not row:
            return None
        run = self.run_row(row["id"])
        return {"id": run["id"], "practice": bool(run["practice"]), "files": run["files"], "result": run["result"], "extra": run["extra"]}

    def watched(self, rid, answer):
        alarms = [{"level": a["level"] if a.get("level") in ("HIGH", "MEDIUM", "LOW") else "HIGH", "text": str(a.get("text"))[:500]}
                  for a in answer["alarms"]]
        with self.lock:
            done = self.db.execute("UPDATE runs SET status='waiting', watch=? WHERE id=? AND status='watching'",
                                   (json.dumps({"alarms": alarms, "note": str(answer.get("note", ""))[:3000]}), rid)).rowcount
        if done:
            self.log("watcher", "checked the agents", f"run {rid}, {len(alarms)} alarm(s)")

    # ---- the human -----------------------------------------------------------
    def blockers(self, run):
        """Reasons why this may not be approved in the normal way."""
        r, out = run["result"], []
        if r["after"]:
            out.append(f"{len(r['after'])} problem(s) are still there after the fix.")
        if r["injection"]:
            out.append("The code tries to give orders to the AI.")
        deps, extra = r.get("deps") or {}, run["extra"] or {}
        bad = sum(f["severity"] == "HIGH" for f in deps.get("findings", []))
        if bad:
            out.append(f"{bad} serious problem(s) in the libraries it uses.")
        if deps.get("error"):
            out.append("The libraries could not be checked: " + deps["error"])
        if extra.get("secrets"):
            out.append(f"{len(extra['secrets'])} secret(s) in old commits. Each real one must be cancelled and replaced.")
        out += extra.get("notes") or []
        return out + [a["text"] for a in run["watch"]["alarms"] if a["level"] == "HIGH"]

    def decide(self, user, rid, approve, reason):
        reason = str(reason or "").strip()[:1000]
        with self.lock:
            run = self.run_row(rid)
            if user["role"] not in ("approver", "admin"):
                raise Problem(403, "Only an approver or admin can decide.")
            if run["status"] != "waiting":
                raise Problem(409, "This run is not waiting for a decision.")
            if not approve and len(reason) < 10:
                raise Problem(400, "Write why you reject it (at least 10 characters), so the developer knows what to change.")
            if approve and run["submitter"] == user["name"] and not self.self_approval:
                raise Problem(403, "You cannot approve your own code. Ask another approver.")
            blockers = self.blockers(run)
            if approve and blockers:
                if user["role"] != "admin":
                    raise Problem(403, "This has open problems. Only an admin can approve it as an exception.")
                if len(reason) < 10:
                    raise Problem(400, "This has open problems. Write why you accept the risk (at least 10 characters).")
            changed = run["result"]["fixed"] != run["files"]
            human = {"approved": bool(approve), "by": user["name"], "when": now(), "reason": reason,
                     "exception": bool(approve and blockers), "own_code": run["submitter"] == user["name"],
                     "what": "the fixed version" if changed else "the code as it was sent",
                     "fingerprint": sha(json.dumps(run["result"]["fixed"], sort_keys=True))}
            self.db.execute("UPDATE runs SET status=?, human=? WHERE id=?",
                            ("approved" if approve else "rejected", json.dumps(human), rid))
            self.log(user["name"], ("approved" if approve else "rejected") + (" as an exception" if human["exception"] else ""),
                     f"run {rid}, {human['what']}, {human['fingerprint'][:12]}" + (f": {reason}" if reason else ""))
        return human

    # ---- what the dashboard sees ---------------------------------------------
    def can_see(self, user, run):
        return user["role"] != "developer" or run["submitter"] == user["name"]

    def list_runs(self, user):
        with self.lock:
            rows = self.db.execute("SELECT id FROM runs WHERE ?='' OR submitter=? ORDER BY id DESC LIMIT 100",
                                   ((user["name"],) * 2 if user["role"] == "developer" else ("", ""))).fetchall()
        return [self.view(user, self.run_row(r["id"]), short=True) for r in rows]

    def view(self, user, run, short=False):
        r = run["result"] or {}
        out = {k: run[k] for k in ("id", "submitter", "title", "created", "status", "human")}
        out.update(practice=bool(run["practice"]), found=len(r.get("before", [])), left=len(r.get("after", [])), error=r.get("error"))
        if short:
            return out
        out["files"], out["source"], out["extra"] = list(run["files"]), run["source"] or {"kind": "files"}, run["extra"] or {}
        if "before" in r:
            changed = {n: t for n, t in r["fixed"].items() if t != run["files"].get(n)}
            out.update({k: r[k] for k in ("before", "after", "injection", "brief", "triage", "review", "verdict", "audit")},
                       deps=r.get("deps"), deps_say=r.get("deps_say", ""), secrets_say=r.get("secrets_say", ""), watch=run["watch"], changed=changed, diff=guardian.hide_secrets(guardian.diff_text(run["files"], r["fixed"])),
                       blockers=self.blockers(run) if run["watch"] else [])
        out["may_decide"] = (run["status"] == "waiting" and user["role"] != "developer")
        out["may_approve"] = (out["may_decide"] and (self.self_approval or run["submitter"] != user["name"])
                              and (not out.get("blockers") or user["role"] == "admin"))
        return out

    def agents(self):
        """How each agent did in the last 50 runs."""
        with self.lock:
            rows = self.db.execute("SELECT result, watch FROM runs WHERE result IS NOT NULL ORDER BY id DESC LIMIT 50").fetchall()
        stats = {n: {"name": n, "answers": 0, "skipped": 0, "failed": 0, "seconds": 0.0}
                 for n in ("triage", "reviewer", "fixer", "approver", "dependency", "secrets", "manager")}
        alarms = 0
        for row in rows:
            for e in json.loads(row["result"]).get("audit", []):
                s = stats.get(e.get("agent"))
                if s:
                    s["answers"] += e["event"] == "agent_call"
                    s["skipped"] += e["event"] == "agent_skipped"
                    s["failed"] += e["event"] == "agent_failed"
                    s["seconds"] += e.get("seconds") or 0
            alarms += len(json.loads(row["watch"])["alarms"]) if row["watch"] else 0
        for s in stats.values():
            s["seconds"] = round(s["seconds"] / s["answers"], 1) if s["answers"] else 0
        return {"agents": list(stats.values()), "watcher_alive": time.time() - self.watcher_seen < 240, "alarms": alarms,
                "github_alive": self.github_alive(), "prs": len(self.pr_runs())}

    # ---- export ---------------------------------------------------------------
    def report(self, run):
        """One check as a text file (Markdown). Secrets are hidden."""
        r, h = run["result"] or {}, run["human"]
        cell = lambda t: str(t).replace("|", "\\|").replace("\n", " ")
        out = [f"# Pipeline Guardian report: run {run['id']}", "", f"- Change: {run['title']}", f"- Sent by: {run['submitter']}, {run['created']}",
               f"- Mode: {'practice, no AI was used' if run['practice'] else 'real AI (' + guardian.MODEL + ')'}", f"- Status: {run['status']}"]
        if h:
            out += [f"- Decision: {'APPROVED' if h['approved'] else 'REJECTED'} by {h['by']}, {h['when']}" + (" (exception, with open problems)" if h["exception"] else ""),
                    f"- Reason: {h['reason'] or 'none given'}", f"- What was decided on: {h['what']}, fingerprint {h['fingerprint']}"]
        if "before" not in r:
            return "\n".join(out + ["", r.get("error") or "Not finished yet."]) + "\n"
        table = lambda title, heads, rows: ["", f"## {title}", ""] + (["| " + " | ".join(heads) + " |", "|" + "---|" * len(heads)] + ["| " + " | ".join(map(cell, x)) + " |" for x in rows] if rows else ["None."])
        rows = lambda fs: [(f["severity"], f["file"], f["line"] or "whole file", f["rule"], f["message"]) for f in fs]
        heads = ("Severity", "File", "Line", "Rule", "What is wrong")
        out += table(f"Problems found ({len(r['before'])})", heads, rows(r["before"])) + table(f"Still there after the fix ({len(r['after'])})", heads, rows(r["after"]))
        if r.get("deps"):
            out += table(f"Libraries ({r['deps']['checked']} checked)", ("Severity", "Library", "Version", "Hole", "What is wrong", "Fix"),
                         [(f["severity"], f["package"], f["version"], f["rule"], f["message"], f["fix"]) for f in r["deps"]["findings"]])
        if (run["extra"] or {}).get("secrets"):
            out += table("Secrets in old commits", ("Kind", "File", "Commit", "Date", "Still in the code"),
                         [(s["kind"], s["file"], s["commit"], s["date"], "yes" if s["still_there"] else "no") for s in run["extra"]["secrets"]])
        if run["watch"]:
            out += table("Watcher alarms", ("Level", "What it saw"), [(a["level"], a["text"]) for a in run["watch"]["alarms"]])
        out += ["", "## Manager's summary", "", r["brief"], "", "## Suggested fix", "", "~~~~~~diff", guardian.hide_secrets(guardian.diff_text(run["files"], r["fixed"])) or "No changes.", "~~~~~~"]
        return "\n".join(out) + "\n"

    def history_csv(self, user):
        """All checks as a table for Excel."""
        with self.lock:
            ids = [r["id"] for r in self.db.execute("SELECT id FROM runs WHERE ?='' OR submitter=? ORDER BY id", ((user["name"],) * 2 if user["role"] == "developer" else ("", "")))]
        safe = lambda v: "'" + v if isinstance(v, str) and v[:1] in "=+-@\t\r" and v else v      # Excel must not run a cell as a formula
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["Run", "Change", "Sent by", "When", "Practice", "Problems found", "Left after fix", "Status", "Decided by", "Decided when", "Exception", "Reason"])
        for i in ids:
            v = self.view(user, self.run_row(i), short=True)
            h = v["human"] or {}
            w.writerow(map(safe, [v["id"], v["title"], v["submitter"], v["created"], "yes" if v["practice"] else "no", v["found"], v["left"], v["status"],
                                  h.get("by", ""), h.get("when", ""), "yes" if h.get("exception") else "", h.get("reason", "")]))
        return "\ufeff" + buf.getvalue()

    # ---- web requests ----------------------------------------------------------
    def handle(self, method, path, headers, body):
        """Answer one request. Returns (status code, data, cookie or None)."""
        try:
            return self.route(method, path.split("?")[0], headers, body)
        except Problem as p:
            return p.code, {"error": p.text}, None
        except Exception as e:
            print("Request problem:", guardian.clean_error(e), flush=True)
            return 500, {"error": "Something went wrong on the server. See the Manager's log."}, None

    def route(self, method, path, headers, body):
        if path == "/healthz":
            return 200, {"ok": True}, None
        data = {}
        if method == "POST":
            try:
                data = json.loads(body or b"{}")
            except ValueError:
                raise Problem(400, "The request is not valid JSON.")
            if not isinstance(data, dict):
                raise Problem(400, "The request must be a JSON object.")

        if path.startswith("/internal/github/"):       # its own key: this door cannot reach the Watcher's
            if not self.github_door or not hmac.compare_digest(headers.get("Authorization", "").encode(), ("Bearer " + self.github_door).encode()):
                raise Problem(401, "Not allowed.")
            self.github_seen = time.time()
            what = path.removeprefix("/internal/github/")
            m = re.fullmatch(r"(repo|told)/(\d+)", what)
            if method == "GET" and what == "next":
                return 200, {"job": self.next_repo()}, None
            if method == "GET" and what == "known":
                return 200, {"known": [f"{r['repo']}#{r['number']}@{r['sha']}" for r in self.pr_runs()]}, None
            if method == "GET" and what == "outbox":
                return 200, {"messages": self.outbox()}, None
            if method == "POST" and what == "pr":
                return 200, {"id": self.pr_arrived(data)}, None
            if method == "POST" and m and m[1] == "repo":
                self.repo_arrived(int(m[2]), data)
                return 200, {"ok": True}, None
            if method == "POST" and m:
                with self.lock:
                    self.db.execute("UPDATE runs SET told=? WHERE id=?", (json.dumps({"status": data["status"], "comment_id": int(data["comment_id"])}), int(m[2])))
                self.log("github agent", "told GitHub", f"run {m[2]}, {data['status']}")
                return 200, {"ok": True}, None
            raise Problem(404, "Not found.")
        if path.startswith("/internal/"):
            if not self.token or not hmac.compare_digest(headers.get("Authorization", "").encode(), ("Bearer " + self.token).encode()):
                raise Problem(401, "Not allowed.")
            if (method, path) == ("GET", "/internal/next"):
                return 200, {"run": self.next_to_watch()}, None
            m = re.fullmatch(r"/internal/report/(\d+)", path)
            if method == "POST" and m and isinstance(data.get("alarms"), list):
                self.watched(int(m.group(1)), data)
                return 200, {"ok": True}, None
            raise Problem(404, "Not found.")

        # Other websites cannot add this header, so they cannot act for a signed-in person.
        if method == "POST" and headers.get("X-Guardian") != "1":
            raise Problem(403, "Missing X-Guardian header.")
        key = next((c.split("=", 1)[1] for c in headers.get("Cookie", "").split("; ") if c.startswith("guardian_session=")), "")
        user = self.who(key)
        cookie = lambda v, age: f"guardian_session={v}; HttpOnly; SameSite=Strict; Path=/; Max-Age={age}"

        if (method, path) == ("GET", "/api/me"):
            return 200, {"setup_needed": not self.has_users(), "user": user, "ai_ready": ai_ready(), "model": guardian.MODEL,
                         "self_approval": self.self_approval, "github": self.github_alive()}, None
        if (method, path) == ("POST", "/api/setup"):
            self.slow_down("*setup*")
            with self.lock:
                if self.has_users() or not self.setup_code:
                    raise Problem(409, "The admin account already exists. Sign in instead.")
                ok = hmac.compare_digest(str(data.get("code", "")).strip().encode(), self.setup_code.encode())
                self.slow_down("*setup*", failed=not ok)
                if not ok:
                    raise Problem(401, "Wrong setup code. It is in the Manager's log.")
                name = self.add_user(data.get("name"), data.get("password"), "admin")
                self.setup_code = None
            self.log(name, "created the admin account")
            return 200, {"ok": True}, cookie(self.new_session(name), SESSION_HOURS * 3600)
        if (method, path) == ("POST", "/api/login"):
            return 200, {"ok": True}, cookie(self.sign_in(data.get("name"), data.get("password")), SESSION_HOURS * 3600)

        if not user:
            raise Problem(401, "Please sign in.")
        if (method, path) == ("POST", "/api/logout"):
            with self.lock:
                self.db.execute("DELETE FROM sessions WHERE id=?", (sha(key),))
            return 200, {"ok": True}, cookie("", 0)
        if (method, path) == ("GET", "/api/sample"):
            return 200, guardian.load_folder(HERE / "sample_app"), None
        if (method, path) == ("GET", "/api/runs"):
            return 200, {"runs": self.list_runs(user)}, None
        if (method, path) == ("POST", "/api/runs"):
            if not isinstance(data.get("files"), dict):
                raise Problem(400, 'Send {"files": {name: text}}.')
            return 200, {"id": self.submit(user["name"], data["files"], bool(data.get("practice", True)), data.get("title"))}, None
        if (method, path) == ("POST", "/api/repos"):
            return 200, {"id": self.submit_repo(user["name"], data.get("url"), data.get("branch"), bool(data.get("practice", True)))}, None
        if (method, path) == ("GET", "/api/export"):
            self.log(user["name"], "exported the history")
            return 200, {"name": "guardian-history.csv", "text": self.history_csv(user)}, None
        m = re.fullmatch(r"/api/runs/(\d{1,12})/report", path)
        if m and method == "GET":
            run = self.run_row(int(m[1]))
            if not self.can_see(user, run):
                raise Problem(404, "No such run.")
            return 200, {"name": f"guardian-run-{run['id']}.md", "text": self.report(run)}, None
        m = re.fullmatch(r"/api/runs/(\d{1,12})(/decision)?", path)
        if m:
            run = self.run_row(int(m.group(1)))
            if not self.can_see(user, run):
                raise Problem(404, "No such run.")
            if method == "GET" and not m.group(2):
                return 200, self.view(user, run), None
            if method == "POST" and m.group(2):
                if not isinstance(data.get("approve"), bool):
                    raise Problem(400, "Say approve true or false.")
                return 200, self.decide(user, run["id"], data["approve"], data.get("reason")), None
        if (method, path) == ("GET", "/api/agents"):
            return 200, self.agents(), None
        if (method, path) == ("GET", "/api/events"):
            if user["role"] == "developer":
                raise Problem(403, "Only approvers and admins can read the log.")
            with self.lock:
                rows = self.db.execute("SELECT time,who,action,detail FROM events ORDER BY id DESC LIMIT 200").fetchall()
            return 200, {"intact": self.log_is_intact(), "events": [dict(r) for r in rows]}, None
        if path == "/api/users":
            if user["role"] != "admin":
                raise Problem(403, "Only an admin can manage people.")
            if method == "POST":
                name = self.add_user(data.get("name"), data.get("password"), data.get("role"))
                self.log(user["name"], "added a person", f"{name} ({data.get('role')})")
            with self.lock:
                rows = self.db.execute("SELECT name,role,created FROM users ORDER BY name").fetchall()
            return 200, {"users": [dict(r) for r in rows]}, None
        raise Problem(404, "Not found.")

def ai_ready():
    return bool(os.environ.get("OPENAI_KEY") and os.environ.get("OPENAI_BASE_URL"))

def make_handler(answer, page=None):
    """A tiny web server. answer(method, path, headers, body) returns (code, data, cookie)."""
    class Handler(BaseHTTPRequestHandler):
        timeout = 30
        def send(self, code, body, ctype="application/json", cookie=None):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Cache-Control", "no-store")
            if cookie:
                self.send_header("Set-Cookie", cookie)
            self.end_headers()
            self.wfile.write(body)

        def go(self, method):
            if method == "GET" and page and self.path.split("?")[0] == "/":
                return self.send(200, page.read_bytes(), "text/html; charset=utf-8")
            try:
                n = int(self.headers.get("Content-Length", 0))
            except ValueError:
                n = -1
            if not 0 <= n <= (MAX_INTERNAL if self.path.startswith("/internal/") and not page else MAX_BODY):
                return self.send(413 if n > 0 else 400, json.dumps({"error": "Too big (max 1 MB)."}).encode())
            code, data, cookie = answer(method, self.path, self.headers, self.rfile.read(n))
            self.send(code, json.dumps(data).encode(), cookie=cookie)

        def do_GET(self):
            self.go("GET")
        def do_POST(self):
            self.go("POST")
        def log_message(self, *a):
            pass
    return Handler

def serve(handler, port, name):
    host = os.environ.get("HOST", "127.0.0.1")          # containers set HOST=0.0.0.0
    ThreadingHTTPServer.daemon_threads = False          # finish open requests before stopping
    srv = ThreadingHTTPServer((host, port), handler)
    # Kubernetes stops a pod with SIGTERM. Without this, it would wait and then kill us.
    signal.signal(signal.SIGTERM, lambda *_: threading.Thread(target=srv.shutdown).start())
    print(f"{name} on http://localhost:{port}  (Ctrl+C to stop)", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    srv.server_close()

def from_env():
    return Manager(os.environ.get("DATA_DIR", HERE / "_guardian_data"), os.environ.get("GUARDIAN_INTERNAL_TOKEN", ""),
                   os.environ.get("GUARDIAN_ALLOW_SELF_APPROVAL", "false").lower() == "true",
                   os.environ.get("GUARDIAN_GITHUB_DOOR", ""))

if __name__ == "__main__":
    manager = from_env()
    if len(manager.token) < 20:
        sys.exit("GUARDIAN_INTERNAL_TOKEN is missing or too short. Create the guardian-internal Secret (see README).")
    threading.Thread(target=manager.work_forever, daemon=True).start()
    serve(make_handler(manager.handle), int(os.environ.get("PORT", "8001")), "Manager")
