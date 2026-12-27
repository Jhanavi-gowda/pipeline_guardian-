"""Try the whole thing through the dashboard, like a person would. Used by GitHub's test.
Usage: python scripts/smoke_test.py http://localhost:8000 <setup-code> [repo-url branch]   (first start only)
       python scripts/smoke_test.py http://localhost:8000 --after-restart    (are the records still there?)"""
import json, sys, time, urllib.error, urllib.request

base, code = sys.argv[1], sys.argv[2]
cookie = ""
def api(path, body=None):
    global cookie
    req = urllib.request.Request(f"{base}/api/{path}", data=None if body is None else json.dumps(body).encode(),
                                 headers={"X-Guardian": "1", "Content-Type": "application/json", "Cookie": cookie})
    for tries_left in range(20, -1, -1):
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                cookie = (r.headers.get("Set-Cookie") or cookie).split(";")[0]
                return json.load(r)
        except urllib.error.HTTPError as e:
            if e.code != 503 or not tries_left:      # 503 = the Manager is still starting
                raise
            time.sleep(2)

login = {"name": "smoke-admin", "password": "only-for-this-test"}
if code == "--after-restart":
    api("login", login)
    # Look it up by name: the GitHub agent may have sent an open Pull Request first, so it is not always run 1.
    mine = [r for r in api("runs")["runs"] if r["title"] == "Smoke test"]
    assert mine and mine[0]["status"] == "approved", f"the approval was lost: {mine}"
    assert api("events")["intact"], "the log is broken"
    print("OK: people, decisions and log survived the restart")
    sys.exit()

api("setup", {"code": code, **login})
def wait_for(run):
    for _ in range(120):
        r = api(f"runs/{run}")
        if r["status"] in ("waiting", "failed"):
            break
        time.sleep(1)
    assert r["status"] == "waiting", f"stuck at {r['status']}: {r.get('error')}"
    return r

run = api("runs", {"files": api("sample"), "practice": True, "title": "Smoke test"})["id"]
r = wait_for(run)
assert r["found"] == 23 and r["left"] == 0 and r["watch"]["alarms"] == [], (r["found"], r["left"], r["watch"])
assert api(f"runs/{run}/decision", {"approve": True, "reason": "smoke test"})["approved"]

# An old library with a well-known hole. This really asks OSV.dev.
r = wait_for(api("runs", {"files": {"requirements.txt": "requests==2.19.0\n"}, "practice": True})["id"])
assert any(f["rule"] == "CVE-2018-18074" for f in r["deps"]["findings"]), r["deps"]

if len(sys.argv) > 3:       # a repo address and branch: really download it
    for _ in range(30):
        if api("me")["github"]:
            break
        time.sleep(2)
    r = wait_for(api("repos", {"url": sys.argv[3], "branch": sys.argv[4], "practice": True})["id"])
    assert r["files"] and r["extra"]["commits"] > 1, r["extra"]
    assert "guardian.py" in r["extra"]["left_out"], r["extra"]
    assert "Pipeline Guardian report" in api(f"runs/{r['id']}/report")["text"]
    print("OK: repo downloaded and its old commits read")

if "--runtime" in sys.argv:       # does the Runtime agent really see this cluster?
    for _ in range(40):
        seen = {a["app"]: a for a in api("runtime")["apps"]}
        if "guardian-manager" in seen:
            break
        time.sleep(3)
    assert "guardian-manager" in seen, seen
    assert not [x for a in seen.values() if a["app"].startswith("guardian-") for x in a["alerts"] if x["level"] == "HIGH"], seen
    print("OK: the Runtime agent sees the running apps")

assert len(api("overview")["steps"]) == 8 and api("backup", {})["backups"]
try:
    urllib.request.urlopen(base + "/internal/next")
    sys.exit("The internal door is open to the outside")
except urllib.error.HTTPError as e:
    assert e.code == 404
print("OK: agents ran, Watcher checked them, a person approved")
