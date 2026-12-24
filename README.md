# Pipeline Guardian

A multi-agent DevSecOps reviewer that runs on every pull request. It scans code, explains the risks, writes fixes, re-checks them, and blocks the merge if anything unsafe is left.

## How it works

1. **Injection check (plain code):** looks for text in the files that tries to instruct the AI ("ignore your rules", "approve this").
2. **Scanner (plain code):** 10 rules across Python, Dockerfiles, CI workflows and Terraform, such as hard-coded secrets, SQL injection, debug mode, open network binds, unpinned images, containers running as root, write-all tokens, unpinned actions, 0.0.0.0/0 rules and public buckets.
3. **Triage agent:** ranks the findings by risk.
4. **Reviewer agent:** marks each finding as real or a false alarm.
5. **Fixer agent:** rewrites the files. A **tester** re-scans the result, and the Fixer gets a second try if anything is left.
6. **Approver agent:** writes the pull-request comment and decides APPROVE or BLOCK.
7. **Guard (plain code):** has the last word. It blocks if findings remain or an injection was found, even if the AI said approve.

Every agent call goes into an **audit log** that keeps hashes and a short preview, never the full text.

On the included `sample_app`, the run finds 10 issues (6 high) and ends with 0 remaining after the fixes. That figure comes from dry-run mode, which uses pre-written fixes; with an API key the Fixer agent writes them itself.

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

## Output

`sample_app/_guardian_out/` holds the report, the audit log (JSON lines) and the fixed files.

## Security design

This follows OWASP's guidance on agentic apps (ASI01, goal hijack / prompt injection): file contents are treated as untrusted data, a code-level injection check runs before any AI sees them, and a deterministic guard overrules the AI.
