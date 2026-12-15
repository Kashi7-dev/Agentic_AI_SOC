import re
from . import config
from .models import IoC

TTP_RE = re.compile(r"\((T\d{4}(?:\.\d{3})?)\)")


def _build_iocs(ip, owned, new_users, c2_ips, stages, evidence_events):
    ips = sorted({ip, *c2_ips, *(config.HOSTS[h] for h in owned if h in config.HOSTS)})
    users = sorted({u for _, u in owned.values() if u} | set(new_users.values()))
    hosts = sorted(owned.keys())
    files = sorted({e.file_path for e in evidence_events if e.file_path})
    commands = sorted({e.command for e in evidence_events if e.command})
    ttps = [m.group(1) for s in stages if (m := TTP_RE.search(s))]
    return IoC(ips=ips, users=users, hosts=hosts, files=files, commands=commands, ttps=ttps).model_dump()


def analyze(ip, events):
    ordered = sorted(events, key=lambda e: e.ts)
    fails = [e for e in ordered if e.type == "ssh_fail" and e.src_ip == ip]
    scans = [e for e in ordered if e.type == "port_scan" and e.src_ip == ip]
    webs = [e for e in ordered if e.type == "web_attack" and e.src_ip == ip]
    brute = len(fails) >= config.FAIL_MIN

    owned = {}  # host -> (ts, user)
    evidence = []
    if brute:
        score = 0.40
        stages = ["brute_force (T1110)"]
        evidence.extend(fails[-config.FAIL_MIN :])
    elif scans or webs:
        score = 0.15 if scans else 0.0
        stages = []
    else:
        score = 0.0
        stages = []

    if scans:
        score += 0.05
        stages.insert(0, "reconnaissance (T1046)")
        evidence.extend(scans[-2:])
    if webs:
        score += 0.25
        stages.append("initial_access (T1190)")
        evidence.extend(webs[-3:])
        for w in webs:
            owned.setdefault(w.host, (w.ts, "www-data"))

    direct_logins = []
    for e in ordered:
        if e.type == "ssh_success" and e.src_ip == ip:
            if brute and e.ts >= fails[0].ts:
                if e.host not in owned:
                    owned[e.host] = (e.ts, e.user)
                    evidence.append(e)
            elif not brute:
                direct_logins.append(e)

    if any(e.type == "ssh_success" and e.src_ip == ip for e in evidence):
        score = max(score, 0.65)
    elif direct_logins:
        for e in direct_logins:
            owned.setdefault(e.host, (e.ts, e.user))

    lateral = exfil = read = priv = susp_exec = persist_mod = False
    new_users = {}
    c2_ips = set()
    internal_ips = set(config.HOSTS.values())

    for e in ordered:
        if e.type == "ssh_success":
            for h, (t, _) in list(owned.items()):
                if e.src_ip == config.HOSTS.get(h) and e.host != h and e.ts >= t:
                    if e.host not in owned:
                        owned[e.host] = (e.ts, e.user)
                    evidence.append(e)
                    lateral = True
        elif e.type == "sensitive_read" and e.host in owned and e.ts >= owned[e.host][0]:
            read = True
            evidence.append(e)
        elif e.type == "priv_esc" and e.host in owned and e.user == owned[e.host][1] and e.ts >= owned[e.host][0]:
            priv = True
            evidence.append(e)
        elif e.type == "exec_suspicious" and e.host in owned and e.ts >= owned[e.host][0]:
            susp_exec = True
            evidence.append(e)
        elif e.type == "persistence_mod" and e.host in owned and e.ts >= owned[e.host][0]:
            persist_mod = True
            evidence.append(e)
        elif e.type == "user_add" and e.host in owned and e.ts >= owned[e.host][0]:
            new_users[e.host] = e.user
            evidence.append(e)
        elif e.type == "flow_out":
            from_owned = any(e.src_ip == config.HOSTS.get(h) and e.ts >= t for h, (t, _) in owned.items())
            if from_owned and (
                e.dst_ip == ip or (e.dst_ip not in internal_ips and e.dst_ip not in config.WHITELIST)
            ):
                exfil = True
                if e.dst_ip and e.dst_ip != ip:
                    c2_ips.add(e.dst_ip)
                evidence.append(e)

    post_hits = any((priv, new_users, lateral, read, exfil, susp_exec, persist_mod))
    if not brute and not scans and not webs:
        if not post_hits:
            return None
        score = 0.25
        stages.append("valid_accounts (T1078)")
        evidence.extend(direct_logins[-2:])

    for hit, weight, name in [
        (priv, 0.15, "privilege_escalation (T1548.003)"),
        (susp_exec, 0.20, "execution (T1059)"),
        (new_users or persist_mod, 0.15, "persistence (T1136.001)"),
        (lateral, 0.25, "lateral_movement (T1021.004)"),
        (read, 0.10, "collection (T1005)"),
        (exfil, 0.25, "exfiltration (T1048)"),
    ]:
        if hit:
            score += weight
            stages.append(name)

    rule_score = round(min(score, 1.0), 2)
    return {
        "ip": ip,
        "c2_ips": sorted(c2_ips),
        "new_users": new_users,
        "rule_score": rule_score,
        "score": rule_score,
        "stages": stages,
        "hosts": {h: u for h, (_, u) in owned.items()},
        "iocs": _build_iocs(ip, owned, new_users, c2_ips, stages, evidence),
        "evidence": [e.raw for e in evidence][-20:],
    }
