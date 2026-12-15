# sudo SOC_URL=http://IP:8000 API_KEY=... HOST_NAME=victim1 python3 shipper.py
import json
import os
import time
import urllib.request

FILES = {
    "auth": "/var/log/auth.log",
    "audit": "/var/log/audit/audit.log",
    "suricata": "/var/log/suricata/eve.json",
    "web": "/var/log/nginx/access.log",
}
SPOOL = os.getenv("SPOOL_FILE", "/tmp/soc-shipper-spool.jsonl")
pos = {s: os.path.getsize(p) for s, p in FILES.items() if os.path.exists(p)}


def _send_payload(body: bytes):
    req = urllib.request.Request(
        os.environ["SOC_URL"] + "/ingest",
        body,
        {"Content-Type": "application/json", "X-API-Key": os.environ["API_KEY"]},
    )
    urllib.request.urlopen(req, timeout=10)


def _flush_spool():
    if not os.path.exists(SPOOL):
        return
    with open(SPOOL, "r", encoding="utf-8") as f:
        queued = [l.strip() for l in f if l.strip()]
    if not queued:
        return
    remaining = []
    for idx, line in enumerate(queued):
        try:
            _send_payload(line.encode("utf-8"))
        except OSError:
            remaining = queued[idx:]
            break
    if remaining:
        with open(SPOOL, "w", encoding="utf-8") as f:
            f.write("\n".join(remaining) + "\n")
    else:
        os.remove(SPOOL)


while True:
    _flush_spool()
    for src, start in list(pos.items()):
        try:
            with open(FILES[src], errors="replace") as f:
                f.seek(start if start <= os.path.getsize(FILES[src]) else 0)
                lines, end = [], f.tell()
                while len(lines) < 500 and (l := f.readline()).endswith("\n"):
                    lines.append(l.rstrip("\n"))
                    end = f.tell()
            if lines:
                payload = json.dumps({"host": os.environ["HOST_NAME"], "source": src, "lines": lines})
                try:
                    _send_payload(payload.encode("utf-8"))
                except OSError as e:
                    print("spooling batch due to error:", src, e)
                    with open(SPOOL, "a", encoding="utf-8") as sf:
                        sf.write(payload + "\n")
                pos[src] = end
        except OSError as e:
            print(src, e)
    time.sleep(2)
