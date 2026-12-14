from . import config

def analyze(ip, events):
    fails = [e for e in events if e.type == "ssh_fail" and e.src_ip == ip]
    if len(fails) < config.FAIL_MIN:
        return None
    score, stages, evidence = 0.40, ["brute_force (T1110)"], fails[-config.FAIL_MIN:]
    owned = {}  # host -> (thời điểm, user)
    for e in events:
        if e.type == "ssh_success" and e.src_ip == ip and e.ts >= fails[0].ts:
            owned.setdefault(e.host, (e.ts, e.user)); evidence.append(e)
    if owned:
        score = 0.65
    lateral = exfil = read = False
    for e in events:
        if e.type == "ssh_success":
            for h, (t, _) in list(owned.items()):
                if e.src_ip == config.HOSTS.get(h) and e.host != h and e.ts >= t:
                    owned.setdefault(e.host, (e.ts, e.user)); evidence.append(e); lateral = True
        elif e.type == "sensitive_read" and e.host in owned and e.ts >= owned[e.host][0]:
            read = True; evidence.append(e)
        elif e.type == "flow_out" and e.dst_ip == ip:
            if any(e.src_ip == config.HOSTS.get(h) and e.ts >= t for h, (t, _) in owned.items()):
                exfil = True; evidence.append(e)
    for hit, weight, name in [(lateral, .25, "lateral_movement (T1021.004)"),
                              (read, .10, "collection (T1005)"), (exfil, .25, "exfiltration (T1048)")]:
        if hit:
            score += weight; stages.append(name)
    return {"ip": ip, "score": min(score, 1.0), "stages": stages,
            "hosts": {h: u for h, (_, u) in owned.items()},
            "evidence": [e.raw for e in evidence][-20:]}
