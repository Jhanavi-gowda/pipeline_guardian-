"""Pipeline Guardian built as a LangGraph agent graph.
Same scanner, prompts, guard and safety rules as guardian.py. LangGraph runs the flow:
nodes = steps, edges = order, one conditional edge = the Fixer/Tester retry loop.
Usage: python guardian_lg.py <folder> [--dry-run] [--strict] [--ask-human] [--graph]"""
import sys, re, json, pathlib
from typing import TypedDict
from langgraph.graph import StateGraph, START, END
import guardian as g

MAX_ROUNDS = 2

class State(TypedDict, total=False):
    files: dict       # original files
    injection: list   # injection hits (code)
    before: list      # scanner findings (code)
    triage: str       # AI
    review: str       # AI
    fixed: dict       # AI-fixed files
    remaining: list   # tester re-scan (code)
    round: int
    note: str
    verdict: str      # approver text, then guard
    decision: str
    human: str
    strict: bool
    ask_human: bool

# ---- code nodes -------------------------------------------------------------
def injection_node(s):
    hits = g.check_injection(s["files"])
    if hits:
        print("POSSIBLE PROMPT INJECTION:", [f"{h['file']}:{h['line']}" for h in hits])
    return {"injection": hits}

def scanner_node(s):
    before = g.scan(s["files"])
    print(f"[1 Scanner] {len(before)} findings")
    return {"before": before, "fixed": s["files"], "remaining": before, "round": 0, "note": ""}

def tester_node(s):
    remaining = g.scan(s["fixed"])
    print(f"[5 Tester] round {s['round']}: {len(remaining)} findings remain")
    note = ""
    if remaining:
        note = ("\n\nYOUR LAST ATTEMPT STILL HAS THESE PROBLEMS, FIX THEM:\n" + g.findings_text(remaining)
                + "\n\nYOUR LAST ATTEMPT:\n" + g.pack_files(s["fixed"]))
    return {"remaining": remaining, "note": note}

def guard_node(s):
    v = s["verdict"]
    if s["remaining"] and "DECISION: APPROVE" in v:   # AI cannot approve while findings remain
        v = v.replace("DECISION: APPROVE", "DECISION: BLOCK") + "\n(Guard overruled the AI: findings remain.)"
    if s["injection"]:                                 # injection means a human must look
        v = v.replace("DECISION: APPROVE", "DECISION: BLOCK")
        if not v.startswith("DECISION: BLOCK"):
            v = "DECISION: BLOCK\n" + v
        v += "\n(Guard: possible prompt injection found. A human must review before merge.)"
    decision = "APPROVE" if v.startswith("DECISION: APPROVE") else "BLOCK"
    g.audit("guard_decision", decision=decision)
    print("[7 Guard]", decision)
    return {"verdict": v, "decision": decision}

def strict_node(s):
    d = s["decision"]
    if s.get("strict") and s["before"] and d == "APPROVE":
        d = "BLOCK"
        g.audit("strict_mode", findings=len(s["before"]))
        print("[8 Strict] code arrived with findings: BLOCK")
    return {"decision": d}

def human_node(s):
    human = "not required"
    d = s["decision"]
    if s.get("ask_human") and d == "APPROVE":
        if sys.stdin.isatty():
            human = "approved" if input("\nHuman approver: merge this? (y/n): ").strip().lower() == "y" else "rejected"
        else:
            human = "waiting (no terminal; run docker with -it)"
        if human != "approved":
            d = "BLOCK"
    g.audit("human_approval", result=human)
    print("[9 Human]", human)
    return {"decision": d, "human": human}

# ---- AI nodes ---------------------------------------------------------------
def triage_node(s):
    return {"triage": g.call_llm("triage", g.TRIAGE, "Findings:\n" + g.findings_text(s["before"]))}

def reviewer_node(s):
    return {"review": g.call_llm("reviewer", g.REVIEWER,
            "FILES:\n" + g.pack_files(s["files"]) + "\n\nRANKED FINDINGS:\n" + s["triage"])}

def fixer_node(s):
    msg = "ORIGINAL FILES:\n" + g.pack_files(s["files"]) + "\n\nREVIEWER NOTES:\n" + s["review"] + s.get("note", "")
    reply = g.call_llm("fixer", g.FIXER, msg, max_tokens=4000)
    return {"fixed": g.parse_files(reply, s["files"]), "round": s["round"] + 1}

def approver_node(s):
    summary = (f"BEFORE: {len(s['before'])} findings\n{g.findings_text(s['before'])}\n\n"
               f"AFTER FIX: {len(s['remaining'])} findings remaining\n{g.findings_text(s['remaining'])}\n\n"
               f"TRIAGE NOTES:\n{s['triage']}\n\nREVIEWER NOTES:\n{s['review']}")
    return {"verdict": g.call_llm("approver", g.APPROVER, summary)}

def retry_or_approve(s):
    """The one conditional edge: still findings and rounds left means back to the Fixer."""
    return "fixer" if s["remaining"] and s["round"] < MAX_ROUNDS else "approver"

def build():
    gr = StateGraph(State)
    for name, fn in [("injection", injection_node), ("scanner", scanner_node), ("triage", triage_node),
                     ("reviewer", reviewer_node), ("fixer", fixer_node), ("tester", tester_node),
                     ("approver", approver_node), ("guard", guard_node), ("strict", strict_node),
                     ("human", human_node)]:
        gr.add_node(name, fn)
    gr.add_edge(START, "injection")
    for a, b in [("injection", "scanner"), ("scanner", "triage"), ("triage", "reviewer"),
                 ("reviewer", "fixer"), ("fixer", "tester")]:
        gr.add_edge(a, b)
    gr.add_conditional_edges("tester", retry_or_approve, {"fixer": "fixer", "approver": "approver"})
    for a, b in [("approver", "guard"), ("guard", "strict"), ("strict", "human"), ("human", END)]:
        gr.add_edge(a, b)
    return gr.compile()

def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    app = build()
    if "--graph" in sys.argv:
        pathlib.Path("graph.mmd").write_text(app.get_graph().draw_mermaid())
        print("Graph written to graph.mmd")
        return
    if "--dry-run" in sys.argv:
        g.DRY_RUN = True
    if not args:
        print("Usage: python guardian_lg.py <folder> [--dry-run] [--strict] [--ask-human] [--graph]")
        sys.exit(2)
    files = g.load_folder(args[0])
    if not files:
        print("No files found"); sys.exit(2)
    print(f"Guardian (LangGraph): {len(files)} files, DRY_RUN={g.DRY_RUN}")
    s = app.invoke({"files": files, "strict": "--strict" in sys.argv, "ask_human": "--ask-human" in sys.argv})
    ai_dismissed = len(re.findall(r"FALSE ALARM", s["review"], re.I))
    g.audit("reviewer_vs_scanner", scanner_findings=len(s["before"]), reviewer_said_false_alarm=ai_dismissed)
    g.audit("final", decision=s["decision"], framework="langgraph")
    print(f"\nFINAL DECISION: {s['decision']}   (human approval: {s['human']})")
    out = pathlib.Path(args[0]) / "_guardian_out"; out.mkdir(exist_ok=True)
    for n, t in s["fixed"].items():
        if t != files[n]:
            d = out / n; d.parent.mkdir(parents=True, exist_ok=True); d.write_text(t)
    (out / "audit.jsonl").write_text("\n".join(json.dumps(e) for e in g.AUDIT) + "\n")
    (out / "report.md").write_text("# Pipeline Guardian report (LangGraph)\n\n" + s["verdict"] +
        f"\n\nFINAL DECISION: {s['decision']} (human approval: {s['human']})\n\n## Findings before\n" +
        g.findings_text(s["before"]) + "\n\n## Findings after\n" + g.findings_text(s["remaining"]) +
        f"\n\n## Measurement\nAI Reviewer called {ai_dismissed} of {len(s['before'])} scanner findings FALSE ALARM.\n")
    print("Report written to", out)
    sys.exit(0 if s["decision"] == "APPROVE" else 1)

if __name__ == "__main__":
    main()
