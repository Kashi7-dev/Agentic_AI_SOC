"""Rule-based immediate response with tiered HITL; prioritized LangGraph multi-agent."""
import itertools
import queue
import threading
import time
from . import agent, config, detector, notify, responder, store

lock = threading.Lock()
jobs: queue.PriorityQueue = queue.PriorityQueue()
_seq = itertools.count()
pending = set()

AI_DELTA = {"malicious": 0.15, "benign": -0.15, "unsure": 0.0}
HIGH_RISK_KEYWORDS = (
    "valid_accounts",
    "initial_access",
    "execution",
    "privilege_escalation",
    "lateral_movement",
    "exfiltration",
)


def _needs_llm_triage(found: dict) -> bool:
    if found["score"] >= config.LLM_TRIAGE_MIN:
        return True
    return any(kw in st for st in found["stages"] for kw in HIGH_RISK_KEYWORDS)


def respond(inc):
    if inc["status"] == "overridden" or inc["score"] <= config.THRESHOLD:
        return
    done = {tuple(a["cmd"]) for a in inc["actions"] if a["ok"]}
    dismissed = {tuple(c) for c in inc.get("dismissed_approvals", [])}
    auto_cmds, approval_cmds = responder.split_plan(inc)
    prev_actions = len(inc["actions"])
    prev_pending = list(inc.get("pending_approvals", []))
    for cmd in auto_cmds:
        if tuple(cmd) not in done:
            ok = responder.run(*cmd) and responder.run(cmd[0], "check-" + cmd[1], cmd[2])
            inc["actions"].append({"cmd": cmd, "ok": ok, "dry_run": config.DRY_RUN, "ts": time.time()})
            if ok:
                done.add(tuple(cmd))
    inc["pending_approvals"] = [
        cmd for cmd in approval_cmds if tuple(cmd) not in done and tuple(cmd) not in dismissed
    ]
    if inc["actions"] or inc["pending_approvals"]:
        if not all(a["ok"] for a in inc["actions"]):
            inc["status"] = "action_failed"
        elif inc["pending_approvals"]:
            inc["status"] = "pending_approval"
        else:
            inc["status"] = "contained"
        inc.setdefault("contained_at", time.time())
        if len(inc["actions"]) > prev_actions or inc["pending_approvals"] != prev_pending:
            notify.send_alert(inc, inc["status"])


def approve_pending(ip: str):
    with lock:
        inc = store.get(ip)
        if not inc:
            return None
        todo = list(inc.get("pending_approvals", []))
        for cmd in todo:
            ok = responder.run(*cmd) and responder.run(cmd[0], "check-" + cmd[1], cmd[2])
            inc["actions"].append({"cmd": cmd, "ok": ok, "dry_run": config.DRY_RUN, "ts": time.time()})
        inc["pending_approvals"] = []
        inc["status"] = "contained" if all(a["ok"] for a in inc["actions"]) else "action_failed"
        store.save(inc)
        return inc


def reject_pending(ip: str):
    with lock:
        inc = store.get(ip)
        if not inc:
            return None
        dismissed = inc.setdefault("dismissed_approvals", [])
        for cmd in inc.get("pending_approvals", []):
            if cmd not in dismissed:
                dismissed.append(cmd)
        inc["pending_approvals"] = []
        inc["status"] = "contained" if inc["actions"] and all(a["ok"] for a in inc["actions"]) else "monitoring"
        store.save(inc)
        return inc


def process():
    with lock:
        events = store.recent()
        internal_ips = set(config.HOSTS.values())
        candidate_ips = {
            e.src_ip
            for e in events
            if e.src_ip
            and e.type in ("ssh_fail", "port_scan", "ssh_success", "web_attack")
            and e.src_ip not in internal_ips
        }
        for ip in candidate_ips:
            found = detector.analyze(ip, events)
            old = store.get(ip)
            if not found or (
                old
                and (
                    old["status"] == "overridden"
                    or (old["stages"], old["hosts"], old.get("c2_ips", []))
                    == (found["stages"], found["hosts"], found.get("c2_ips", []))
                )
            ):
                continue
            inc = {
                "created": time.time(),
                "status": "monitoring",
                "actions": [],
                "pending_approvals": [],
                "dismissed_approvals": [],
                "trace": [],
                "steps": [],
                "review": None,
                **(old or {}),
                **found,
            }
            if inc.get("review") and (v := inc["review"].get("verdict")) in AI_DELTA:
                inc["score"] = round(max(0.0, min(1.0, inc["rule_score"] + AI_DELTA[v])), 2)
            inc["ti"] = store.threat_intel(ip)
            inc["related_ips"] = store.related_incidents(ip, found["hosts"], found["iocs"].get("users", []))
            triage = _needs_llm_triage(found)
            inc["ai"] = "queued" if triage else "skipped_low_risk"
            respond(inc)
            store.save(inc)
            if triage and ip not in pending:
                pending.add(ip)
                jobs.put((-inc["score"], next(_seq), ip))


def worker():
    while True:
        _, _, ip = jobs.get()
        pending.discard(ip)
        try:
            with lock:
                case = store.get(ip)
                if not case:
                    continue
                case["ai"] = "running"
                store.save(case)
            keys = ("ip", "score", "rule_score", "stages", "hosts", "c2_ips", "iocs", "evidence")
            out = agent.analyze({k: case.get(k) for k in keys}, store.recent())
            with lock:
                inc = store.get(ip)
                if not inc:
                    continue
                inc["trace"] = out["trace"]
                inc["steps"] = out.get("steps", [])
                inc["review"] = out["review"]
                inc["ai"] = "done" if out["review"] else "failed"
                if out["review"]:
                    delta = AI_DELTA.get(out["review"]["verdict"], 0.0)
                    base_score = inc.get("rule_score", inc["score"])
                    inc["score"] = round(max(0.0, min(1.0, base_score + delta)), 2)
                    respond(inc)
                store.save(inc)
        except Exception as e:
            print("worker:", type(e).__name__, e)


def expire():
    while True:
        time.sleep(10)
        with lock:
            for inc in store.incidents():
                old = [
                    a
                    for a in inc["actions"]
                    if a["cmd"][1] == "block"
                    and a["ok"]
                    and not a.get("expired")
                    and time.time() - a["ts"] > config.BLOCK_TTL
                ]
                for a in old:
                    a["expired"] = responder.run(a["cmd"][0], "unblock", a["cmd"][2])
                if old:
                    store.save(inc)


threading.Thread(target=expire, daemon=True).start()
threading.Thread(target=worker, daemon=True).start()
