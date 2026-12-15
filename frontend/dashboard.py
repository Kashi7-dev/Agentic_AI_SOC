import os
from datetime import datetime
from html import escape
import altair as alt
import httpx
import pandas as pd
import streamlit as st

API = os.getenv("API_URL", "http://localhost:8000")
H = {"X-API-Key": os.getenv("API_KEY", "change-me")}
RED, AMBER, GREEN, BLUE, GREY = "#ef4444", "#f59e0b", "#22c55e", "#2563eb", "#334155"
STAGES = {
    "reconnaissance": "Recon",
    "initial_access": "Initial Access",
    "brute_force": "Brute Force",
    "valid_accounts": "Valid Accounts",
    "execution": "Execution",
    "privilege_escalation": "PrivEsc",
    "persistence": "Persistence",
    "lateral_movement": "Lateral",
    "collection": "Collection",
    "exfiltration": "Exfiltration",
}

st.set_page_config(page_title="Agentic AI SOC", page_icon="🛡️", layout="wide")
st.title("🛡️ Agentic AI SOC — Autonomous Threat Detection & Response")


def call(method, path):
    r = httpx.request(method, API + path, headers=H, timeout=120)
    r.raise_for_status()
    return r


def card(col, label, value, color):
    col.markdown(
        f'<div style="background:#131c2e;border-left:5px solid {color};border-radius:10px;padding:14px">'
        f'<div style="opacity:.75;font-size:.9rem">{label}</div>'
        f'<div style="font-size:2rem;font-weight:700">{escape(str(value))}</div></div>',
        unsafe_allow_html=True,
    )


def gauge(score, rule_score=None):
    c = RED if score > 0.85 else AMBER if score >= 0.5 else GREEN
    sub = f"Rule: {rule_score:.0%} → Final: {score:.0%}" if rule_score is not None else f"Score: {score:.0%}"
    st.markdown(
        f'<div style="width:150px;height:150px;border-radius:50%;margin:auto;display:grid;place-items:center;'
        f'background:conic-gradient({c} {score*360}deg,{GREY} 0)"><div style="width:115px;height:115px;border-radius:50%;'
        f'background:#0b1220;display:grid;place-items:center;font-size:1.8rem;font-weight:700">{score:.0%}</div></div>'
        f'<p style="text-align:center;margin-top:8px"><b>{sub}</b><br><span style="opacity:.7">Auto-remediation &gt; 85%</span></p>',
        unsafe_allow_html=True,
    )


def kill_chain(stages):
    hit = {s.split(" ")[0] for s in stages}
    st.markdown(
        " ➜ ".join(
            f'<span style="background:{RED if k in hit else GREY};padding:6px 12px;border-radius:16px;'
            f'white-space:nowrap;line-height:2.8;font-size:.85rem">{v}</span>'
            for k, v in STAGES.items()
        ),
        unsafe_allow_html=True,
    )


def network(i, hosts, criticality):
    isolated = (
        {a["cmd"][0] for a in i["actions"] if a["cmd"][1] == "isolate" and a["ok"]}
        if i["status"] != "overridden"
        else set()
    )
    dot = (
        'digraph{bgcolor="transparent";rankdir=LR;node[shape=box,style="filled,rounded",fontcolor=white,color=white];'
        f'edge[color=white];A[label="Attacker\\n{i["ip"]}",fillcolor="{RED}"];'
    )
    prev = "A"
    for n, h in enumerate(hosts):
        owned = h in i["hosts"]
        crit = criticality.get(h, "standard")
        state, color = ("isolated", BLUE) if h in isolated else ("compromised", AMBER) if owned else ("healthy", GREEN)
        dot += f'h{n}[label="{h} [{crit}]\\n{state}",fillcolor="{color}"];'
        if owned:
            dot += f"{prev}->h{n};"
            prev = f"h{n}"
    for m, c2 in enumerate(i.get("c2_ips", [])):
        dot += f'c{m}[label="Exfil / C2\\n{c2}",fillcolor="{RED}"];{prev}->c{m};'
    st.graphviz_chart(dot + "}")


def render_reasoning(i):
    steps = i.get("steps") or []
    if steps:
        for stp in steps:
            who = stp.get("agent", "Agent")
            icon = "🔎" if who == "Investigator" else "⚖️"
            with st.chat_message(who, avatar=icon):
                st.markdown(f"**Step {stp.get('step', '?')} — {who}**")
                st.write(stp.get("thought", ""))
                if stp.get("tool") and stp["tool"] != "verdict":
                    st.code(f"Tool: {stp['tool']}({stp.get('arg', '')})\nObservation: {stp.get('observation', '')}", language=None)
    else:
        for line in i.get("trace", []):
            who, icon = (
                ("Investigator", "🔎")
                if line.startswith("Investigator")
                else ("Reviewer", "⚖️")
                if line.startswith("Reviewer")
                else ("Tool", "🧰")
            )
            with st.chat_message(who, avatar=icon):
                st.text(line)


@st.fragment(run_every=5)
def view():
    try:
        info = call("GET", "/status").json()
        incidents, events = call("GET", "/incidents").json(), call("GET", "/events").json()
        audits = call("GET", "/audit").json()
    except httpx.HTTPError as e:
        st.error(f"Cannot reach the backend: {e}")
        return

    with st.sidebar:
        st.header("⚙️ SOC Telemetry")
        st.markdown(f"**Mode:** `{'DRY_RUN (Simulation)' if info['dry_run'] else 'LIVE ENFORCEMENT'}`")
        st.markdown(f"**LLM Model:** `{info['model']}`")
        st.markdown(f"**Priority Queue:** `{info['queue']}`")
        st.markdown(f"**Confidence Threshold:** `{info.get('threshold', 0.85):.0%}`")
        if info["dry_run"]:
            st.divider()
            st.subheader("🧪 Attack Simulator")
            if st.button("Simulate APT Kill-Chain", use_container_width=True):
                res = call("POST", "/simulate/apt_killchain").json()
                st.success(f"Injected {res['parsed']} APT events")
            if st.button("Simulate Stolen Key + Exfil", use_container_width=True):
                res = call("POST", "/simulate/stolen_key_exfil").json()
                st.success(f"Injected {res['parsed']} key-compromise events")
            if st.button("Simulate Web RCE + Persistence", use_container_width=True):
                res = call("POST", "/simulate/web_rce_persist").json()
                st.success(f"Injected {res['parsed']} web/exec events")
            if st.button("Simulate False Positive (Admin)", use_container_width=True):
                res = call("POST", "/simulate/false_positive_admin").json()
                st.info(f"Injected {res['parsed']} benign events")
            if st.button("Reset Lab Data", type="secondary", use_container_width=True):
                call("POST", "/reset")
                st.warning("Cleared events and incidents")

    if info["dry_run"]:
        st.warning("DRY RUN: response actions are simulated. Nothing is really blocked on victim hosts.")

    open_ = sum(i["status"] in ("monitoring", "pending_approval", "action_failed", "override_failed") for i in incidents)
    ioc_total = sum(len((i.get("iocs") or {}).get("ips", [])) + len((i.get("iocs") or {}).get("users", [])) for i in incidents)
    c = st.columns(5)
    card(c[0], "Events", len(events), "#38bdf8")
    card(c[1], "Incidents", len(incidents), AMBER if incidents else GREEN)
    card(c[2], "Needs attention", open_, RED if open_ else GREEN)
    card(c[3], "Contained", sum(i["status"] == "contained" for i in incidents), GREEN)
    card(c[4], "Extracted IoCs", ioc_total, "#a855f7")

    t1, t2, t3, t4 = st.tabs(["Incidents & Response", "IoC Intelligence", "Events & Telemetry", "Policy & Audit Log"])

    with t3:
        if events:
            df = pd.DataFrame(events)
            df["time"] = [datetime.fromtimestamp(t).isoformat() for t in df.ts]
            c1, c2 = st.columns([2, 1])
            with c1:
                st.altair_chart(
                    alt.Chart(df)
                    .mark_circle(size=140)
                    .encode(
                        x=alt.X("time:T", axis=alt.Axis(format="%H:%M:%S")),
                        y="host:N",
                        color="type:N",
                        tooltip=["host", "type", "user", "src_ip", "dst_ip"],
                    ),
                    use_container_width=True,
                )
            with c2:
                st.altair_chart(
                    alt.Chart(df).mark_bar().encode(x="count():Q", y=alt.Y("type:N", sort="-x"), color="type:N"),
                    use_container_width=True,
                )
            st.dataframe(df[["host", "type", "src_ip", "dst_ip", "user", "raw"]], hide_index=True, use_container_width=True)
        else:
            st.info("No events ingested yet.")

    with t4:
        st.subheader("IP Whitelist")
        st.write("IP addresses that are never blocked:", info["whitelist"])
        new = st.text_input("IP address")
        a, b = st.columns(2)
        for col, label, rm in ((a, "Add", "false"), (b, "Remove", "true")):
            if col.button(label) and new:
                try:
                    call("PUT", f"/whitelist/{new.strip()}?remove={rm}")
                    st.success("Saved")
                except httpx.HTTPError:
                    st.error("Invalid or protected IP address")
        st.caption(f"Firewall blocks expire automatically after {info['ttl']} seconds.")
        st.divider()
        st.subheader("SOC Admin Audit Trail")
        if audits:
            adf = pd.DataFrame(audits)
            adf["time"] = [datetime.fromtimestamp(t).strftime("%Y-%m-%d %H:%M:%S") for t in adf.ts]
            st.dataframe(adf[["time", "actor", "action", "target", "detail"]], hide_index=True, use_container_width=True)
        else:
            st.caption("No admin actions recorded yet.")

    with t2:
        if not incidents:
            st.info("No IoCs extracted yet.")
        else:
            ioc_rows = []
            ttp_rows = []
            for inc in incidents:
                iocs = inc.get("iocs") or {}
                ioc_rows.append(
                    {
                        "Incident IP": inc["ip"],
                        "Confidence": f"{inc['score']:.0%}",
                        "Status": inc["status"],
                        "IPs": ", ".join(iocs.get("ips", [])),
                        "Users": ", ".join(iocs.get("users", [])),
                        "Files": ", ".join(iocs.get("files", [])),
                        "Commands": ", ".join(iocs.get("commands", [])),
                        "MITRE TTPs": ", ".join(iocs.get("ttps", [])),
                    }
                )
                for ttp in iocs.get("ttps", []):
                    ttp_rows.append({"TTP": ttp, "Incident": inc["ip"]})
            st.dataframe(pd.DataFrame(ioc_rows), hide_index=True, use_container_width=True)
            if ttp_rows:
                st.subheader("MITRE ATT&CK Techniques Observed")
                tdf = pd.DataFrame(ttp_rows)
                st.altair_chart(
                    alt.Chart(tdf).mark_bar(color=RED).encode(x="count():Q", y=alt.Y("TTP:N", sort="-x")),
                    use_container_width=True,
                )

    with t1:
        if not incidents:
            st.success("No incidents detected. Use the Simulator in the sidebar or send logs to /ingest.")
            return
        by_ip = {i["ip"]: i for i in incidents}
        ip = st.selectbox("Attacker IP", list(by_ip), key="ip")
        i = by_ip[ip]
        kill_chain(i["stages"])
        left, right = st.columns([1, 3])
        with left:
            gauge(i["score"], i.get("rule_score"))
            st.markdown(f"**Status:** `{i['status']}`")
            if ti_info := i.get("ti"):
                st.caption(f"🌐 TI: {ti_info.get('country', '?')} | {ti_info.get('asn', '?')} ({ti_info.get('scope', '?')})")
            if rel := i.get("related_ips"):
                st.warning(f"🔗 Related Campaign IPs: {', '.join(rel)}")
        with right:
            network(i, list(info["hosts"]), info.get("criticality", {}))

        if pending_ap := i.get("pending_approvals"):
            st.error(f"Human-in-the-Loop Approval Required for critical asset isolation: {pending_ap}")
            ap1, ap2 = st.columns(2)
            with ap1:
                if st.button("✅ Approve Critical Host Isolation", type="primary", use_container_width=True):
                    call("POST", f"/incidents/{ip}/approve")
                    st.success("Approved and executed!")
            with ap2:
                if st.button("❌ Dismiss Isolation", use_container_width=True):
                    call("POST", f"/incidents/{ip}/reject")
                    st.info("Isolation dismissed.")

        log, side = st.columns(2)
        with log:
            st.subheader(f"Autonomous Agent Loop ({i.get('ai', 'n/a')})")
            render_reasoning(i)
            if r := i.get("review"):
                st.info(f"Reviewer Verdict: {r['verdict'].upper()}")
                st.markdown(f"**Summary:** {r['summary']}")
                st.markdown(f"**False-positive risk:** {r['false_positive_risk']}")
                st.markdown(f"**Recommendation:** {r['recommendation']}")

        with side:
            st.subheader("Extracted IoCs")
            st.json(i.get("iocs", {}))
            st.subheader("Automated Response Actions")
            if i["actions"]:
                st.dataframe(
                    pd.DataFrame(
                        [
                            {
                                "host": a["cmd"][0],
                                "action": a["cmd"][1],
                                "target": a["cmd"][2],
                                "ok": a["ok"],
                                "expired": a.get("expired", False),
                            }
                            for a in i["actions"]
                        ]
                    ),
                    hide_index=True,
                    use_container_width=True,
                )
            else:
                st.caption("No automated containment triggered (score <= 85% or overridden).")
            st.subheader("Evidence")
            st.code("\n".join(i["evidence"]), language=None)
            dl1, dl2 = st.columns(2)
            with dl1:
                st.download_button(
                    "Download Report (.md)",
                    call("GET", f"/incidents/{ip}/report?fmt=md").text,
                    f"incident-{ip}.md",
                    use_container_width=True,
                )
            with dl2:
                st.download_button(
                    "Download Report (.json)",
                    call("GET", f"/incidents/{ip}/report?fmt=json").text,
                    f"incident-{ip}.json",
                    use_container_width=True,
                )
            sure = st.checkbox("I confirm the override", key=f"ok-{ip}")
            if st.button("Override: undo actions", disabled=not sure or i["status"] == "overridden"):
                st.write(call("POST", f"/incidents/{ip}/override").json())


view()
