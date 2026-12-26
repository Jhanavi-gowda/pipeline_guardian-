"""Pipeline Guardian web app. Run it, open http://localhost:8000, drop files in, watch the agents work.
No new libraries: only Python's built-in http.server plus guardian.py."""
import io, json, os, re, signal, pathlib, threading, contextlib, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import guardian

HERE = pathlib.Path(__file__).parent
MAX_BODY = 1_000_000          # 1 MB per request
MAX_FILES = 40
LOCK = threading.Lock()       # guardian keeps global state, so one run at a time

def clean_files(raw):
    """Keep only safe file names and text content. Nothing is ever written to disk."""
    out = {}
    for name, text in (raw or {}).items():
        name = str(name).replace("\\", "/").lstrip("/")
        if ".." in name.split("/") or not isinstance(text, str) or not guardian.is_wanted(name, text):
            continue
        out[name[:200]] = text
        if len(out) >= MAX_FILES:
            break
    return out

def run(files, dry, strict):
    with LOCK:
        guardian.AUDIT.clear()
        guardian.DRY_RUN = dry
        log = io.StringIO()
        with contextlib.redirect_stdout(log):
            r = guardian.run_pipeline(files)
        decision = "APPROVE" if r["verdict"].startswith("DECISION: APPROVE") else "BLOCK"
        dismissed = len(re.findall(r"FALSE ALARM", r["review"], re.I))
        strict_hit = bool(strict and r["before"] and decision == "APPROVE")
        if strict_hit:
            decision = "BLOCK"
        guardian.audit("web_run", decision=decision, findings=len(r["before"]), strict=strict, dry=dry)
        changed = {n: t for n, t in r["fixed"].items() if t != files.get(n)}
        return {
            "decision": decision, "strict_blocked": strict_hit, "dry_run": dry,
            "before": r["before"], "after": r["after"], "injection": r["injection"],
            "verdict": r["verdict"], "review": r["review"], "ai_dismissed": dismissed,
            "changed": changed, "audit": list(guardian.AUDIT), "log": log.getvalue(),
            "when": datetime.datetime.now().isoformat(timespec="seconds"),
        }

class H(BaseHTTPRequestHandler):
    def _send(self, code, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/":
            self._send(200, (HERE / "index.html").read_bytes(), "text/html; charset=utf-8")
        elif self.path == "/healthz":      # Kubernetes asks this to see if the app is alive
            self._send(200, json.dumps({"ok": True}))
        elif self.path == "/sample":
            root = HERE / "sample_app"
            files = guardian.load_folder(root) if root.exists() else {}
            self._send(200, json.dumps(files))
        else:
            self._send(404, json.dumps({"error": "not found"}))

    def do_POST(self):
        if self.path != "/run":
            return self._send(404, json.dumps({"error": "not found"}))
        try:
            n = int(self.headers.get("Content-Length", 0))
        except ValueError:
            n = -1
        if n < 0:
            return self._send(400, json.dumps({"error": "bad Content-Length"}))
        if n > MAX_BODY:
            return self._send(413, json.dumps({"error": "too big (max 1 MB)"}))
        try:
            req = json.loads(self.rfile.read(n))
        except ValueError:
            return self._send(400, json.dumps({"error": "the request is not valid JSON"}))
        if not isinstance(req, dict) or not isinstance(req.get("files"), dict):
            return self._send(400, json.dumps({"error": 'send {"files": {name: text}}'}))
        if not req.get("dry", True) and not (os.environ.get("OPENAI_KEY") and os.environ.get("OPENAI_BASE_URL")):
            return self._send(400, json.dumps({"error": "No AI key is set on the server. Tick Practice mode, or add the key."}))
        try:
            files = clean_files(req["files"])
            if not files:
                return self._send(400, json.dumps({"error": "no bash, Python, YAML, Terraform or Dockerfile files"}))
            res = run(files, bool(req.get("dry", True)), bool(req.get("strict", True)))
            self._send(200, json.dumps(res))
        except Exception as e:
            self._send(500, json.dumps({"error": f"{type(e).__name__}: {e}"}))

    def log_message(self, *a):
        pass

if __name__ == "__main__":
    host = os.environ.get("HOST", "127.0.0.1")     # containers set HOST=0.0.0.0
    port = int(os.environ.get("PORT", "8000"))
    ThreadingHTTPServer.daemon_threads = False     # let a running scan finish before we stop
    srv = ThreadingHTTPServer((host, port), H)
    # Kubernetes stops a pod with SIGTERM. Without this, it would wait and then kill us.
    signal.signal(signal.SIGTERM, lambda *_: threading.Thread(target=srv.shutdown).start())
    print(f"Guardian web app on http://localhost:{port}  (Ctrl+C to stop)", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    srv.server_close()
