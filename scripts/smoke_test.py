"""Try the whole thing through the dashboard, like a person would. Used by GitHub's test.
Usage: python scripts/smoke_test.py http://localhost:8000 <setup-code>        (first start only)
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
    assert api("runs/1")["status"] == "approved", "the approval was lost"
    assert api("events")["intact"], "the log is broken"
    print("OK: people, decisions and log survived the restart")
    sys.exit()

api("setup", {"code": code, **login})
run = api("runs", {"files": api("sample"), "practice": True})["id"]
for _ in range(60):
    r = api(f"runs/{run}")
    if r["status"] in ("waiting", "failed"):
        break
    time.sleep(1)
assert r["status"] == "waiting", f"stuck at {r['status']}: {r.get('error')}"
assert r["found"] == 23 and r["left"] == 0 and r["watch"]["alarms"] == [], (r["found"], r["left"], r["watch"])
assert api(f"runs/{run}/decision", {"approve": True, "reason": "smoke test"})["approved"]
try:
    urllib.request.urlopen(base + "/internal/next")
    sys.exit("The internal door is open to the outside")
except urllib.error.HTTPError as e:
    assert e.code == 404
print("OK: agents ran, Watcher checked them, a person approved")
