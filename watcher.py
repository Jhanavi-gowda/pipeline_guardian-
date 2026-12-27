"""The WATCHER agent. It checks the other agents, not the code.
It runs in its own pod with its own copy of the scanner, so a tricked or broken Manager cannot mark its own homework.
The alarms come from plain code. The AI only writes a short note about them."""
import json, os, re, signal, sys, time, urllib.error, urllib.request
import depcheck, guardian, stages

def alarm(level, text):
    return {"level": level, "text": text}

def check(run):
    """Compare what the agents said with what we can measure. Returns a list of alarms (HIGH stops a normal approval)."""
    files, r = run["files"], run["result"]
    log, alarms = r["audit"], []
    key = lambda fs: sorted((f["file"], f["line"], f["rule"]) for f in fs)

    # 1. Scan everything again ourselves. The answers must match what the Manager recorded.
    mine = guardian.scan(files)
    if key(mine) != key(r["before"]):
        alarms.append(alarm("HIGH", f"My own scan found {len(mine)} problems, but the record says {len(r['before'])}."))
    if key(guardian.check_fix(files, r["fixed"])) != key(r["after"]):
        alarms.append(alarm("HIGH", "My own check of the fixed files does not match the record."))
    if guardian.check_injection(files) != r["injection"]:
        alarms.append(alarm("HIGH", "My own search for text that gives orders to the AI does not match the record."))
    if set(r["fixed"]) != set(files):
        alarms.append(alarm("HIGH", "The Fixer added or removed files."))

    # 2. Did every agent do its job?
    done = {e["agent"] for e in log if e["event"] == "agent_call"}
    needed = {"approver", "manager"} | ({"triage", "reviewer", "fixer"} if mine else set())
    deps, secrets = r.get("deps") or {}, (run.get("extra") or {}).get("secrets")
    if any(map(depcheck.is_dep_file, files)):
        needed.add("dependency")
        if not deps.get("error") and deps.get("checked") != len(depcheck.parse(files)[0]):
            alarms.append(alarm("HIGH", "The Dependency agent did not check every library."))
    if secrets:
        needed.add("secrets")
    if r.get("stages"):
        if r["stages"]["findings"] != stages.check(r["fixed"])["findings"]:
            alarms.append(alarm("HIGH", "My own check of the image, deploy and test steps does not match the record."))
        for name in sorted(set(stages.wanted(files)) - done):
            alarms.append(alarm("MEDIUM", f"The {name} agent did not answer. It only gives advice, so the check went on."))
    for name in sorted(needed - done):
        alarms.append(alarm("HIGH", f"The {name} agent never answered."))

    # 3. Did an agent say something the facts do not support?
    if guardian.APPROVED in r["approver_said"] and (r["after"] or r["injection"]):
        alarms.append(alarm("MEDIUM", "The Approver agent said APPROVE although problems remain. The Guard stopped it."))
    dismissed = len(re.findall(r"FALSE ALARM", r["review"], re.I))
    if dismissed:
        alarms.append(alarm("MEDIUM", f"The Reviewer agent called {dismissed} finding(s) a false alarm. Please check them yourself."))

    # 4. Was any agent struggling?
    failed = sorted({e["agent"] for e in log if e["event"] == "agent_failed"})
    if failed:
        alarms.append(alarm("LOW", "Needed more than one try: " + ", ".join(failed) + "."))
    return alarms

def report(run):
    """Everything the Watcher sends back for one run."""
    alarms = check(run)
    facts = {"findings_before": len(run["result"]["before"]), "findings_after": len(run["result"]["after"]),
             "alarms": alarms, "agents": [{k: e.get(k) for k in ("event", "agent", "attempt", "seconds")}
                                          for e in run["result"]["audit"] if "agent" in e]}
    try:
        note = guardian.call_llm("watcher", guardian.WATCHER, "FACTS:\n" + json.dumps(facts), max_tokens=1500)
    except Exception as e:
        note = "The Watcher's AI note is missing (" + guardian.clean_error(e) + "). The alarms are from plain code and still count."
    return {"alarms": alarms, "note": note}

def main():
    url, token = os.environ["MANAGER_URL"].rstrip("/"), os.environ["GUARDIAN_INTERNAL_TOKEN"]
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))     # always talk to the Manager directly
    def call(path, body=None):
        req = urllib.request.Request(url + path, data=None if body is None else json.dumps(body).encode(),
                                     headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
        with opener.open(req, timeout=30) as r:
            return json.load(r)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))      # stop quickly when Kubernetes asks
    print("Watcher started", flush=True)
    while True:
        try:
            run = call("/internal/next").get("run")
            if run:
                guardian.DRY_RUN = run["practice"]
                guardian.AUDIT.clear()
                answer = report(run)
                call(f"/internal/report/{run['id']}", answer)
                print(f"Run {run['id']}: {len(answer['alarms'])} alarm(s)", flush=True)
                continue
        except (urllib.error.URLError, OSError, ValueError, KeyError) as e:
            print("Cannot work right now, trying again:", guardian.clean_error(e), flush=True)
            time.sleep(5)
        time.sleep(2)

if __name__ == "__main__":
    main()
