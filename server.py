"""The dashboard.
On Kubernetes it only shows the page and passes requests to the Manager pod (MANAGER_URL).
On your own computer, "python server.py" runs the dashboard, Manager and Watcher together."""
import json, os, pathlib, secrets, shutil, threading, time, urllib.error, urllib.request
import guardian, manager

PAGE = pathlib.Path(__file__).parent / "index.html"

def pass_on(url):
    """Send /api requests to the Manager. Its /internal door is never reachable from here."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    def answer(method, path, headers, body):
        if path == "/healthz":
            return 200, {"ok": True}, None
        if not path.startswith("/api/"):
            return 404, {"error": "Not found."}, None
        send = {k: headers[k] for k in ("Cookie", "Content-Type", "X-Guardian") if headers.get(k)}
        req = urllib.request.Request(url + path, data=body if method == "POST" else None, headers=send, method=method)
        try:
            with opener.open(req, timeout=25) as r:
                return r.status, json.load(r), r.headers.get("Set-Cookie")
        except urllib.error.HTTPError as e:
            return e.code, json.load(e), None
        except (OSError, ValueError):
            return 503, {"error": "The Manager is not answering yet. Try again in a moment."}, None
    return answer

def all_in_one():
    """For your own computer: no Kubernetes needed."""
    import watcher
    os.environ.setdefault("GUARDIAN_ALLOW_SELF_APPROVAL", "true")
    m = manager.from_env()
    def watch():
        while True:
            run = m.next_to_watch()
            if run:
                with manager.AI_LOCK:
                    guardian.DRY_RUN = run["practice"]
                    answer = watcher.report(run)
                m.watched(run["id"], answer)
            time.sleep(1)
    for job in (m.work_forever, m.backup_forever, watch):
        threading.Thread(target=job, daemon=True).start()
    # The GitHub agent runs here too, if git is installed. It talks to the Manager without going over the network.
    if shutil.which("git"):
        import github_agent
        m.github_door = secrets.token_hex(16)
        def call(path, body=None):
            code, data, _ = m.handle("GET" if body is None else "POST", path, {"Authorization": "Bearer " + m.github_door}, json.dumps(body or {}).encode())
            if code != 200:
                raise ValueError(data["error"])
            return data
        threading.Thread(target=github_agent.work, args=(call,), daemon=True).start()
    return lambda method, path, headers, body: (m.handle(method, path, headers, body) if not path.startswith("/internal")
                                                else (404, {"error": "Not found."}, None))

if __name__ == "__main__":
    url = os.environ.get("MANAGER_URL", "").rstrip("/")
    manager.serve(manager.make_handler(pass_on(url) if url else all_in_one(), PAGE), int(os.environ.get("PORT", "8000")), "Guardian dashboard")
