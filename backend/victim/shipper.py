# sudo SOC_URL=http://IP:8000 API_KEY=... HOST_NAME=victim1 python3 shipper.py
import json, os, time, urllib.request
FILES = {"auth": "/var/log/auth.log", "audit": "/var/log/audit/audit.log", "suricata": "/var/log/suricata/eve.json"}
pos = {s: os.path.getsize(p) for s, p in FILES.items() if os.path.exists(p)}
while True:
    for src, start in list(pos.items()):
        try:
            with open(FILES[src], errors="replace") as f:
                f.seek(start if start <= os.path.getsize(FILES[src]) else 0)
                lines, end = [], f.tell()
                while len(lines) < 500 and (l := f.readline()).endswith("\n"):
                    lines.append(l.rstrip("\n"))
                    end = f.tell()
            if lines:
                body = json.dumps({"host": os.environ["HOST_NAME"], "source": src, "lines": lines}).encode()
                req = urllib.request.Request(os.environ["SOC_URL"] + "/ingest", body,
                      {"Content-Type": "application/json", "X-API-Key": os.environ["API_KEY"]})
                urllib.request.urlopen(req, timeout=10)
                pos[src] = end
        except OSError as e:
            print(src, e)
    time.sleep(2)
