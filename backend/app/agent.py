import time
from typing import TypedDict
from langgraph.graph import StateGraph, START, END
from . import config, llm, responder, store

class S(TypedDict):
    inc: dict
    events: list
    extra: list
    steps: int
    verdict: object

def analyst(s):
    v = llm.ask({"incident": s["inc"], "observations": s["extra"]})
    note = f"LLM: tool={v.tool}, verdict={v.verdict}" if v else "LLM lỗi, dùng luật"
    s["inc"]["trace"].append(note)
    return {"verdict": v, "steps": s["steps"] + 1}

def tool(s):
    h = s["verdict"].host
    found = [e.raw for e in s["events"] if e.host == h][-15:]
    s["inc"]["trace"].append(f"Tool events_for_host({h!r}): {len(found)} dòng")
    return {"extra": s["extra"] + found}

def route(s):
    v = s["verdict"]
    return "tool" if v and v.tool != "none" and s["steps"] < 3 else "score"

def score(s):
    inc, v = s["inc"], s["verdict"]
    if v:  # LLM chỉ được chỉnh rất nhỏ
        inc["score"] += {"malicious": .04, "benign": -.04, "unsure": 0}[v.verdict]
        inc["summary"] = v.summary[:1000]
    inc["score"] = round(max(0, min(inc["score"], 1)), 2)
    return {"inc": inc}

def respond(s):
    inc = s["inc"]
    done = {tuple(a["cmd"]) for a in inc["actions"] if a["ok"]}
    for cmd in responder.plan(inc):
        if tuple(cmd) in done:
            continue
        ok = responder.run(*cmd) and responder.run(cmd[0], "check-" + cmd[1], cmd[2])
        inc["actions"].append({"cmd": cmd, "ok": ok, "dry_run": config.DRY_RUN, "ts": time.time()})
    inc["status"] = "contained" if all(a["ok"] for a in inc["actions"]) else "action_failed"
    return {"inc": inc}

g = StateGraph(S)
for name, fn in [("analyst", analyst), ("tool", tool), ("score", score), ("responder", respond)]:
    g.add_node(name, fn)
g.add_edge(START, "analyst")
g.add_conditional_edges("analyst", route, ["tool", "score"])
g.add_edge("tool", "analyst")
g.add_conditional_edges("score", lambda s: "responder" if s["inc"]["score"] > config.THRESHOLD else END,
                        ["responder", END])
g.add_edge("responder", END)
graph = g.compile()

def investigate(found, events):
    old = store.get(found["ip"])
    if old and (old["status"] == "overridden" or
                (old["stages"] == found["stages"] and old["hosts"] == found["hosts"] and old["status"] != "action_failed")):
        return
    inc = {**found, "status": "monitoring", "summary": "", "trace": [],
           "actions": old["actions"] if old else []}
    out = graph.invoke({"inc": inc, "events": events, "extra": [], "steps": 0, "verdict": None})
    store.save(out["inc"])
