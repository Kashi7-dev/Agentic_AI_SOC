"""Multi-agent LangGraph SOC pipeline: Investigator (ReAct) -> Tools -> Reviewer -> Reporter."""
from typing import Literal, TypedDict
from langgraph.graph import END, START, StateGraph
from pydantic import BaseModel
from . import config, llm, store


class Step(BaseModel):
    thought: str
    tool: Literal[
        "host_timeline",
        "ip_activity",
        "user_activity",
        "user_baseline",
        "threat_intel",
        "asset_context",
        "ioc_summary",
        "finish",
    ]
    arg: str = ""


class Review(BaseModel):
    verdict: Literal["malicious", "benign", "unsure"]
    summary: str
    false_positive_risk: str
    recommendation: str


class S(TypedDict):
    case: dict
    events: list
    notes: list
    trace: list
    steps: list
    step: object
    review: object


def _filter_events(events, predicate, limit=12):
    return [f"{e.host} {e.type} user={e.user or '-'} src={e.src_ip or '-'} {e.raw}" for e in events if predicate(e)][-limit:]


def _run_tool(tool_name: str, arg: str, s: S) -> list[str] | dict:
    events = s["events"]
    if tool_name == "host_timeline":
        db_hits = store.query_events(host=arg, limit=12) if arg else []
        src = db_hits or [e for e in events if e.host == arg]
        return _filter_events(src, lambda _: True)
    if tool_name == "ip_activity":
        db_hits = store.query_events(ip=arg, limit=12) if arg else []
        src = db_hits or [e for e in events if arg in (e.src_ip, e.dst_ip)]
        return _filter_events(src, lambda _: True)
    if tool_name == "user_activity":
        db_hits = store.query_events(user=arg, limit=12) if arg else []
        src = db_hits or [e for e in events if e.user == arg]
        return _filter_events(src, lambda _: True)
    if tool_name == "user_baseline":
        return store.user_baseline(arg, s["case"].get("ip", ""))
    if tool_name == "threat_intel":
        return store.threat_intel(arg or s["case"].get("ip", ""))
    if tool_name == "asset_context":
        h = arg or next(iter(s["case"].get("hosts", {})), "")
        return {
            "host": h,
            "ip": config.HOSTS.get(h, "unknown"),
            "criticality": config.ASSET_CRITICALITY.get(h, "standard"),
            "auto_isolate_critical": config.AUTO_ISOLATE_CRITICAL,
        }
    if tool_name == "ioc_summary":
        return s["case"].get("iocs", {})
    return []


def investigator(s: S):
    step = llm.ask(
        "You are the SOC Investigator (ReAct agent). Inspect the case and observations, "
        "then pick ONE tool (`host_timeline`, `ip_activity`, `user_activity`, `user_baseline`, "
        "`threat_intel`, `asset_context`, `ioc_summary`) with `arg` (host, IP, or username) "
        "to gather missing evidence, or `finish`.",
        {"case": s["case"], "observations": s["notes"]},
        Step,
    )
    if step:
        line = f"Investigator: {step.thought} -> {step.tool}({step.arg})"
        entry = {
            "step": len(s["steps"]) + 1,
            "agent": "Investigator",
            "thought": step.thought,
            "tool": step.tool,
            "arg": step.arg,
            "observation": "",
        }
    else:
        line = "Investigator: no response from LLM"
        entry = {
            "step": len(s["steps"]) + 1,
            "agent": "Investigator",
            "thought": "No response from LLM",
            "tool": "finish",
            "arg": "",
            "observation": "",
        }
    return {"step": step, "trace": s["trace"] + [line], "steps": s["steps"] + [entry]}


def tools(s: S):
    t = s["step"]
    result = _run_tool(t.tool, t.arg, s)
    obs_summary = (
        f"{len(result)} log lines" if isinstance(result, list) else f"keys: {list(result.keys())}"
    )
    obs = {"tool": t.tool, "arg": t.arg, "result": result}
    steps = list(s["steps"])
    if steps:
        steps[-1] = {**steps[-1], "observation": obs_summary if isinstance(result, list) else str(result)}
    return {
        "notes": s["notes"] + [obs],
        "trace": s["trace"] + [f"Observation ({t.tool}): {obs_summary}"],
        "steps": steps,
    }


def route(s: S):
    t = s["step"]
    return "tools" if t and t.tool != "finish" and len(s["notes"]) < 5 else "reviewer"


def reviewer(s: S):
    r = llm.ask(
        "You are the SOC Reviewer. Challenge the Investigator's findings, look for benign/false-positive "
        "explanations (e.g. admin typo, scheduled backup), then provide verdict (`malicious`, `benign`, `unsure`), "
        "summary, false_positive_risk, and concrete remediation recommendation.",
        {"case": s["case"], "observations": s["notes"]},
        Review,
    )
    line = f"Reviewer: {r.verdict} — {r.summary}" if r else "Reviewer: no response from LLM"
    entry = {
        "step": len(s["steps"]) + 1,
        "agent": "Reviewer",
        "thought": r.summary if r else "No response from LLM",
        "tool": "verdict",
        "arg": r.verdict if r else "unsure",
        "observation": r.false_positive_risk if r else "",
    }
    return {
        "review": r.model_dump() if r else None,
        "trace": s["trace"] + [line],
        "steps": s["steps"] + [entry],
    }


g = StateGraph(S)
g.add_node("investigator", investigator)
g.add_node("tools", tools)
g.add_node("reviewer", reviewer)
g.add_edge(START, "investigator")
g.add_conditional_edges("investigator", route, ["tools", "reviewer"])
g.add_edge("tools", "investigator")
g.add_edge("reviewer", END)
graph = g.compile()


def analyze(case, events):
    return graph.invoke(
        {"case": case, "events": events, "notes": [], "trace": [], "steps": [], "step": None, "review": None}
    )


def report_json(i: dict) -> dict:
    return {
        "incident_ip": i["ip"],
        "status": i["status"],
        "confidence": i["score"],
        "rule_score": i.get("rule_score", i["score"]),
        "stages": i["stages"],
        "compromised_hosts": i["hosts"],
        "iocs": i.get("iocs", {}),
        "pending_approvals": i.get("pending_approvals", []),
        "review": i.get("review"),
        "reasoning_steps": i.get("steps", []),
        "actions": i["actions"],
        "evidence": i["evidence"],
    }


def report(i):
    r = i.get("review") or {}
    iocs = i.get("iocs") or {}
    out = [
        f"# Incident Report: {i['ip']}",
        "",
        f"- **Status:** {i['status']}",
        f"- **Confidence:** {i['score']:.0%} (rule baseline: {i.get('rule_score', i['score']):.0%})",
        f"- **MITRE ATT&CK:** {', '.join(i['stages'])}",
        f"- **Compromised hosts:** {', '.join(f'{h} ({u})' for h, u in i['hosts'].items()) or 'none'}",
        "",
        "## Extracted IoCs",
        f"- **IPs:** {', '.join(iocs.get('ips', [])) or '-'}",
        f"- **Users:** {', '.join(iocs.get('users', [])) or '-'}",
        f"- **Files:** {', '.join(iocs.get('files', [])) or '-'}",
        f"- **Commands:** {', '.join(iocs.get('commands', [])) or '-'}",
        f"- **TTPs:** {', '.join(iocs.get('ttps', [])) or '-'}",
        "",
        "## AI Analysis",
        r.get("summary", "No LLM analysis."),
        "",
        "## False-positive risk",
        r.get("false_positive_risk", "-"),
        "",
        "## Recommendation",
        r.get("recommendation", "-"),
        "",
        "## Reasoning Trace",
    ]
    for st in i.get("steps", []):
        out.append(f"- Step {st['step']} [{st['agent']}]: {st['thought']} ({st['tool']} {st['arg']}) -> {st['observation']}")
    out += ["", "## Automated Actions"]
    out += [
        f"- {' '.join(a['cmd'])}: {'OK' if a['ok'] else 'FAILED'}{' (simulated)' if a['dry_run'] else ''}"
        for a in i["actions"]
    ]
    if pending := i.get("pending_approvals"):
        out += ["", "## Pending HITL Approvals"] + [f"- {' '.join(cmd)}" for cmd in pending]
    return "\n".join(out + ["", "## Evidence"] + [f"    {x}" for x in i["evidence"]])
