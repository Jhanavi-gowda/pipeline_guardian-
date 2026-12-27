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
- **Web dashboard:** `python server.py`, then open http://localhost:8000. The Manager and Watcher run inside it. The setup code is printed in the terminal.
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
docker build -t pipeline-guardian:2.3.0 -f Dockerfile .
docker build -t pipeline-guardian-web:2.3.0 -f Dockerfile.web .
kubectl apply -f k8s/00-namespace.yaml
kubectl -n guardian create secret generic guardian-internal "--from-literal=token=$([guid]::NewGuid())$([guid]::NewGuid())"
kubectl -n guardian create secret generic guardian-github-door "--from-literal=token=$([guid]::NewGuid())$([guid]::NewGuid())"
kubectl -n guardian create secret generic guardian-runtime-door "--from-literal=token=$([guid]::NewGuid())$([guid]::NewGuid())"
kubectl -n guardian create secret generic guardian-ai --from-env-file=.env
kubectl apply -f k8s/
kubectl -n guardian get pods
kubectl -n guardian logs deployment/guardian-manager
kubectl -n guardian port-forward service/guardian-web 8000:80
```
The `guardian-internal`, `guardian-github-door` and `guardian-runtime-door` lines are for PowerShell. They make random passwords that the Watcher, the GitHub agent and the Runtime agent use to talk to the Manager.
The `guardian-ai` line is only for real AI runs: skip it for practice mode. Write the values in `.env` without quotes.

Open http://localhost:8000 and create the admin account with the setup code from the Manager's log.

Scan a repo without the dashboard: edit the three `CHANGE ME` values in `k8s/jobs/scan-job.yaml`, then
```
kubectl create -f k8s/jobs/scan-job.yaml
kubectl -n guardian logs -l app=guardian-scan -c scan --tail=-1 -f
```
A Job marked **Failed** normally means the Guardian said BLOCK.

| File | What it makes |
|---|---|
| `k8s/00-namespace.yaml` | A separate area that refuses root or privileged pods |
| `k8s/10-config.yaml` | Settings: model name, self-approval |
| `k8s/20-network-policy.yaml` | Who may call whom |
| `k8s/30-web.yaml` | Dashboard: 2 copies, holds no data and no AI key |
| `k8s/40-manager.yaml` | Manager: 1 copy, with a disk for its records |
| `k8s/50-watcher.yaml` | Watcher: checks the other agents |
| `k8s/60-github.yaml` | GitHub agent: Pull Requests and repo downloads. No AI key |
| `k8s/70-runtime.yaml` | Runtime agent: may only read the list of pods. No AI key |
| `k8s/jobs/scan-job.yaml` | One scan: fetch the repo, then check it |

### Pull Requests, old secrets and libraries

- **GitHub agent:** looks for new Pull Requests in the repos listed in `GUARDIAN_PR_REPOS` (every 5 minutes, or every minute with a token) and sends the changed files to the agents. A new push replaces the old check.
- **Secrets agent:** when you check a whole repo, every old commit is searched for passwords and keys. The values are never shown or sent to the AI.
- **Dependency agent:** looks up every library in `requirements*.txt` and `package-lock.json` at [OSV.dev](https://osv.dev). Only names and versions are sent.

Pull Requests use the AI key only for the people in `GUARDIAN_PR_AI_FOR`. Everyone else gets the plain scan, so a stranger cannot spend your key.

**To write results back on GitHub** (optional), create a fine-grained token for this one repo with *Pull requests: write*, *Commit statuses: write* and *Contents: read*. Put `GITHUB_TOKEN=...` in a file, then:
```
kubectl -n guardian create secret generic guardian-github --from-env-file=<that file>
kubectl -n guardian rollout restart deployment/guardian-github
```
Without a token, the results are only on the dashboard. The Guardian never merges anything.

`.guardianignore` lists files to skip. For a Pull Request it is read from the main branch, so a Pull Request cannot hide its own files.

`.github/workflows/guardian.yml` also runs the plain scan on every Pull Request inside GitHub, without AI or keys, so there is a check even when your cluster is off.

### An agent for every step of the pipeline

| Step | Agents | What they do |
|---|---|---|
| Plan | Threat | Lists what an attacker would look at first |
| Code | Triage, Reviewer, Fixer, Secrets | Find and fix unsafe code, find old secrets |
| Pull request | GitHub, Approver | Pick up Pull Requests, suggest a decision |
| Build | Dependency | Known holes in libraries |
| Test | Test | Suggests which tests are missing |
| Package | Image | Old base images, passwords baked into images |
| Deploy | Deploy | Public services, missing HTTPS, roles that allow everything |
| Run | Runtime | Crashing, privileged or outdated apps in the cluster |
| All steps | Manager, Watcher | Run the others, and check them |

The Threat, Test, Image and Deploy agents give advice. Their HIGH findings also stop a normal approval. The Image agent reads the Dockerfile: it does not open the finished image, so a scanner such as Trivy is still useful for that.

### Who decides

1. The **Manager** sends the code through Triage, Reviewer, Fixer and Approver, retries an agent that fails, and writes a summary.
2. The **Watcher** scans the code again by itself and compares. It raises an alarm if an agent skipped its job or said something untrue. Without its report, nothing can be approved.
3. A **person** approves or rejects. If problems remain, only an admin can approve, and must write why. Rejecting always needs a reason.

Roles: **developer** sends code and sees only their own checks, **approver** also decides, **admin** also adds people.
Every step goes into a log where each line holds the fingerprint of the line before, so a line changed in the middle shows up. **History** can be exported for Excel, and each check as a report.

### Using it with a team

- **Company mode** (Settings page): nobody may approve their own code. Pull Requests are matched by the GitHub name on the People page.
- **Backups:** made every day on a second disk, newest 14 kept. Download one from the Settings page now and then. To go back to one, set `GUARDIAN_RESTORE` to its file name on the Manager (`kubectl -n guardian set env deployment/guardian-manager GUARDIAN_RESTORE=guardian-....db`). The database from before is kept too.
- **HTTPS:** give the dashboard a certificate and it only accepts HTTPS, on port 443 of the service:
  ```
  kubectl -n guardian create secret tls guardian-tls --cert=tls.crt --key=tls.key
  kubectl -n guardian rollout restart deployment/guardian-web
  ```
  Use a certificate from your company or from Let's Encrypt. Browsers warn about a home-made one.
- **AI key:** use one that your company owns.

The Manager's disk holds the submitted code, so treat it as private.

If a pod shows `ErrImagePull` or `ImagePullBackOff`, the cluster cannot see your local images. For kind, run `kind load docker-image pipeline-guardian:2.3.0 pipeline-guardian-web:2.3.0`.

The dashboard uses plain HTTP until you add a certificate. Do not open it to a network without one.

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
