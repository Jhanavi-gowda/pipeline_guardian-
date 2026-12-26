# Pipeline Guardian

A multi-agent DevSecOps reviewer that runs on every pull request. It scans code, explains the risks, writes fixes, re-checks them, and blocks the merge if anything unsafe is left.

## How it works

1. **Injection check (plain code):** looks for text in the files that tries to instruct the AI ("ignore your rules", "approve this").
2. **Scanner (plain code):** checks bash scripts, Python, Dockerfiles, CI workflows, Terraform and Kubernetes manifests, such as hard-coded secrets, SQL injection, debug mode, open network binds, unpinned images, containers running as root, write-all tokens, unpinned actions, 0.0.0.0/0 rules, public buckets, `curl | bash`, `eval`, unsafe `rm -rf`, and privileged pods. Bash also goes through [ShellCheck](https://www.shellcheck.net).
3. **Triage agent:** ranks the findings by risk.
4. **Reviewer agent:** marks each finding as real or a false alarm.
5. **Fixer agent:** rewrites the files. A **tester** re-scans the result (and rejects a "fix" that just deletes or breaks the code), and the Fixer gets a second try if anything is left.
6. **Approver agent:** writes the pull-request comment and decides APPROVE or BLOCK.
7. **Guard (plain code):** has the last word. It blocks if findings remain or an injection was found, even if the AI said approve.

Every agent call goes into an **audit log** that keeps hashes and a short preview, never the full text.

On the included `sample_app`, the run finds 23 issues (14 high) and ends with 0 remaining after the fixes. That figure comes from dry-run mode, which uses pre-written fixes; with an API key the Fixer agent writes them itself.

## Run it

```bash
pip install -r requirements.txt
python guardian.py sample_app --dry-run      # no API key needed
```

With a model (OpenAI-compatible API), add a `.env` file. Never commit it.
```
OPENAI_KEY=...
OPENAI_BASE_URL=...
```
```bash
python guardian.py sample_app --strict       # --strict: block if the submitted code had any finding
```

- **LangGraph version:** `pip install -r requirements-lg.txt`, then `python guardian_lg.py sample_app --dry-run`
- **Web dashboard:** `python server.py`, then open http://localhost:8000
- **CI:** `.github/workflows/` runs it on every pull request in Docker, and uploads the report, audit log and fixed files.

## Run it on Kubernetes

You need Docker and a cluster. On a laptop, turn on Kubernetes in Docker Desktop (Settings > Kubernetes), or use kind or minikube.

**With bash** (Linux, macOS, Git Bash or WSL):
```bash
bash scripts/k8s-up.sh                                   # build, install, wait until ready
bash scripts/k8s-scan.sh <repo-url> <branch> <folder>    # scan a public GitHub repo
bash scripts/k8s-down.sh                                 # remove everything
```

**By hand** (these also work in PowerShell):
```
docker build -t pipeline-guardian:2.0.0 -f Dockerfile .
docker build -t pipeline-guardian-web:2.0.0 -f Dockerfile.web .
kubectl apply -f k8s/
kubectl -n guardian create secret generic guardian-ai --from-env-file=.env
kubectl -n guardian rollout restart deployment/guardian-web
kubectl -n guardian get pods
kubectl -n guardian port-forward service/guardian-web 8000:80
```
Then open http://localhost:8000. The `create secret` line is only for real AI runs: skip it for practice mode. Write the values in `.env` without quotes.

Scan a repo: edit the three `CHANGE ME` values in `k8s/jobs/scan-job.yaml`, then
```
kubectl create -f k8s/jobs/scan-job.yaml
kubectl -n guardian logs -l app=guardian-scan -c scan --tail=-1 -f
```
A Job marked **Failed** normally means the Guardian said BLOCK.

| File | What it makes |
|---|---|
| `k8s/00-namespace.yaml` | A separate area that refuses root or privileged pods |
| `k8s/10-config.yaml` | Settings: model name and dry-run mode |
| `k8s/20-network-policy.yaml` | No calls in; only DNS and HTTPS out |
| `k8s/30-web.yaml` | Dashboard: 2 copies, health checks, one address |
| `k8s/jobs/scan-job.yaml` | One scan: fetch the repo, then check it |

If a pod shows `ErrImagePull` or `ImagePullBackOff`, the cluster cannot see your local images. For kind, run `kind load docker-image pipeline-guardian:2.0.0 pipeline-guardian-web:2.0.0`.

The dashboard has no login. Do not expose it with an Ingress or LoadBalancer without adding one.

## Tests

```bash
pip install -r requirements-lg.txt pytest
python -m pytest tests
```
`.github/workflows/k8s.yml` runs these, then starts a small real cluster (kind) and checks the install and a scan.

## Output

`sample_app/_guardian_out/` holds the report, the audit log (JSON lines), the fixed files and `fixes.diff`. Use `--out=DIR` to write somewhere else and `--show-diff` to print the fixes.

## Security design

This follows OWASP's guidance on agentic apps (ASI01, goal hijack / prompt injection): file contents are treated as untrusted data, a code-level injection check runs before any AI sees them, and a deterministic guard overrules the AI.
