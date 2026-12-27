"""The GITHUB agent. It is the only pod that touches other people's repos, and it holds no AI key.
1. Pull Requests: it looks for new ones, sends the changed files to the Manager, and (only if you give it a GitHub token)
   writes the result back on GitHub. It never approves or merges anything.
2. Whole repos: when someone asks for it on the dashboard, it downloads the repo and reads all old commits for secrets."""
import json, os, pathlib, re, shutil, signal, subprocess, sys, tempfile, time, urllib.error, urllib.parse, urllib.request
import guardian, history

API = os.environ.get("GITHUB_API", "https://api.github.com")
RAW = os.environ.get("GITHUB_RAW", "https://raw.githubusercontent.com")
WEB = os.environ.get("GITHUB_WEB", "https://github.com")
TOKEN = os.environ.get("GITHUB_TOKEN", "").strip()
REPOS = [r for r in re.split(r"[\s,]+", os.environ.get("GUARDIAN_PR_REPOS", "")) if re.fullmatch(r"[\w.-]+/[\w.-]+", r)]
AI_FOR = {n.lower() for n in re.split(r"[\s,]+", os.environ.get("GUARDIAN_PR_AI_FOR", "")) if n}
EVERY = 60 if TOKEN else 300          # seconds. Without a token GitHub allows only 60 questions an hour.
MAX_PR_FILES, MAX_REPO_FILES, MAX_FILE, MAX_TOTAL = 40, 200, 200_000, 1_500_000

def web(url, body=None, method=None, accept="application/vnd.github+json", raw=False):
    headers = {"Accept": accept, "User-Agent": "pipeline-guardian", "Content-Type": "application/json"}
    if TOKEN and url.startswith(API):
        headers["Authorization"] = "Bearer " + TOKEN
    req = urllib.request.Request(url, data=None if body is None else json.dumps(body).encode(), headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=30) as r:
        data = r.read(MAX_FILE + 1 if raw else 20_000_000)
    return data if raw else json.loads(data)

def one_file(repo, sha, path):
    where = f"{repo}/{sha}/{urllib.parse.quote(path)}"
    if TOKEN:
        return web(f"{API}/repos/{repo}/contents/{urllib.parse.quote(path)}?ref={sha}", accept="application/vnd.github.raw+json", raw=True)
    return web(f"{RAW}/{where}", raw=True)

def read_ignore(repo, sha):
    try:
        return guardian.ignore_list(one_file(repo, sha, ".guardianignore").decode(errors="replace"))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return []
        raise

def collect_pr(repo, pr):
    """Download the changed files. Anything we could not check becomes a note, and a note stops a normal approval."""
    sha, files, notes, skipped, page = pr["head"]["sha"], {}, [], 0, 1
    ignore = read_ignore(repo, pr["base"]["sha"])          # from the base, so a Pull Request cannot switch its own check off
    changed = []
    while True:
        part = web(f"{API}/repos/{repo}/pulls/{pr['number']}/files?per_page=100&page={page}")
        changed += part
        if len(part) < 100 or page >= 30:
            break
        page += 1
    names = [f["filename"] for f in changed if f["status"] != "removed"]
    left_out = [n for n in names if guardian.is_ignored(n, ignore)]
    for name in (n for n in names if n not in left_out):
        no_dot = "." not in name.split("/")[-1]
        if not guardian.WANTED.search(name) and not no_dot:
            continue
        if len(files) >= MAX_PR_FILES:
            skipped += 1
            continue
        data = one_file(repo, sha, name)
        if len(data) > MAX_FILE:
            skipped += 1
            continue
        text = data.decode(errors="replace")
        if guardian.is_wanted(name, text):
            files[name] = text
    if skipped:
        notes.append(f"{skipped} file(s) were too big or too many, so they were not checked.")
    if ".guardianignore" in names:
        notes.append("This Pull Request changes .guardianignore, the list of files the Guardian skips.")
    return files, notes, left_out

def check_repo(job):
    """Download a whole repo with all its history, in a folder that is deleted afterwards."""
    if not re.fullmatch(r"[\w.-]+/[\w.-]+", job["repo"]):
        raise ValueError("bad repo name")
    folder = pathlib.Path(tempfile.mkdtemp(dir=os.environ.get("WORK_DIR")))
    try:
        env = {"PATH": os.environ["PATH"], "HOME": str(folder), "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1",
               **{k: v for k, v in os.environ.items() if k.lower() in ("https_proxy", "no_proxy", "ssl_cert_file", "git_ssl_cainfo")}}
        cmd = ["git", "clone", "--quiet", "--single-branch", "--no-tags"] + ([f"--branch={job['branch']}"] if job["branch"] else [])
        r = subprocess.run(cmd + ["--", f"{WEB}/{job['repo']}", str(folder / "repo")], env=env, capture_output=True, text=True, timeout=300)
        if r.returncode:
            raise ValueError("Could not download the repo. Is it public, and are the name and branch right?")
        repo = folder / "repo"
        rules = repo / ".guardianignore"
        ignore = guardian.ignore_list(rules.read_text(errors="replace")) if rules.is_file() and not rules.is_symlink() else []
        found = guardian.load_folder(repo)
        left_out = [n for n in found if guardian.is_ignored(n, ignore)]
        files, notes, size, skipped = {}, [], 0, 0
        for name, text in found.items():
            if name in left_out:
                continue
            if len(files) >= MAX_REPO_FILES or len(text) > MAX_FILE or size + len(text) > MAX_TOTAL:
                skipped += 1
                continue
            files[name], size = text, size + len(text)
        if skipped:
            notes.append(f"{skipped} file(s) were too big or too many, so they were not checked.")
        if not files:
            notes.append("The repo has no files of a kind the Guardian can read, so only the old commits were checked.")
        now, room = [], 30_000_000                        # today's text, to see which old secrets are still there
        for p in repo.rglob("*"):
            if p.is_file() and not p.is_symlink() and ".git" not in p.relative_to(repo).parts and p.stat().st_size < min(MAX_FILE, room):
                now.append(p.read_text(errors="ignore"))
                room -= len(now[-1])
        secrets, more = history.scan(repo, ignore, "\n".join(now))
        commits = subprocess.run(["git", "-C", str(repo), "rev-list", "--count", "HEAD"], env=env, capture_output=True, text=True).stdout.strip()
        return {"files": files, "secrets": secrets, "notes": notes + more, "left_out": left_out[:50], "commits": int(commits or 0)}
    finally:
        shutil.rmtree(folder, ignore_errors=True)

def look_for_prs(call, known):
    for repo in REPOS:
        for pr in web(f"{API}/repos/{repo}/pulls?state=open&per_page=50"):
            key = f"{repo}#{pr['number']}@{pr['head']['sha']}"
            if key in known:
                continue
            files, notes, left_out = collect_pr(repo, pr)
            author = (pr.get("user") or {}).get("login", "unknown")
            if files or notes:
                call("/internal/github/pr", {"repo": repo, "number": pr["number"], "sha": pr["head"]["sha"], "title": pr["title"], "author": author,
                                             "files": files, "notes": notes, "left_out": left_out[:50], "practice": author.lower() not in AI_FOR})
            elif TOKEN:
                web(f"{API}/repos/{repo}/statuses/{pr['head']['sha']}", {"state": "success", "context": "pipeline-guardian", "description": "No files that the Guardian checks"})
            known.add(key)
            print(f"{key}: {len(files)} file(s) to check", flush=True)

def tell_github(call):
    """Write results back. Only with a token."""
    for m in call("/internal/github/outbox")["messages"]:
        base = f"{API}/repos/{m['repo']}"
        web(f"{base}/statuses/{m['sha']}", {"state": m["state"], "context": "pipeline-guardian", "description": m["description"][:140]})
        if m["comment_id"]:
            cid = web(f"{base}/issues/comments/{m['comment_id']}", {"body": m["comment"]}, method="PATCH")["id"]
        else:
            cid = web(f"{base}/issues/{m['number']}/comments", {"body": m["comment"]})["id"]
        call(f"/internal/github/told/{m['id']}", {"status": m["status"], "comment_id": cid})

def main():
    url, door = os.environ["MANAGER_URL"].rstrip("/"), os.environ["GUARDIAN_GITHUB_DOOR"]
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    def call(path, body=None):
        req = urllib.request.Request(url + path, data=None if body is None else json.dumps(body).encode(),
                                     headers={"Authorization": "Bearer " + door, "Content-Type": "application/json"})
        with opener.open(req, timeout=60) as r:
            return json.load(r)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    work(call)

def work(call):
    """The endless loop. call(path, body) talks to the Manager."""
    print(f"GitHub agent started. Watching: {', '.join(REPOS) or 'no repos'}. Token: {'yes' if TOKEN else 'no (reads only)'}", flush=True)
    known, next_look = None, 0
    while True:
        try:
            if known is None:
                known = set(call("/internal/github/known")["known"])
            job = call("/internal/github/next").get("job")
            if job:
                try:
                    answer = check_repo(job)
                except (ValueError, OSError, subprocess.TimeoutExpired) as e:
                    answer = {"error": str(e) if isinstance(e, ValueError) else type(e).__name__}
                call(f"/internal/github/repo/{job['id']}", answer)
                print(f"Repo {job['repo']}: " + (answer.get("error") or f"{len(answer['files'])} file(s), {len(answer['secrets'])} old secret(s)"), flush=True)
                continue
            if TOKEN:
                tell_github(call)
            if time.time() > next_look:
                next_look = time.time() + EVERY
                look_for_prs(call, known)
        except urllib.error.HTTPError as e:
            print(f"Got answer {e.code} from {urllib.parse.urlsplit(e.url).netloc}. Trying again later.", flush=True)
            time.sleep(10)
        except (OSError, ValueError, KeyError, TypeError) as e:
            print("Cannot work right now, trying again:", guardian.clean_error(e), flush=True)
            time.sleep(5)
        time.sleep(3)

if __name__ == "__main__":
    main()
