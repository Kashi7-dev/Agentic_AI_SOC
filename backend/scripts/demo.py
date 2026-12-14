# Giả lập chuỗi tấn công để thử backend (chạy với DRY_RUN=1)
import httpx, json, time
H = {"X-API-Key": "change-me"}
def send(host, source, lines):
    print(httpx.post("http://localhost:8000/ingest", headers=H,
                     json={"host": host, "source": source, "lines": lines}).json())
    time.sleep(1)
ssh = lambda r, ip: f"host sshd[1]: {r} password for alice from {ip} port 5000 ssh2"
atk = "192.168.56.100"
send("victim1", "auth", [ssh("Failed", atk)] * 6)
send("victim1", "auth", [ssh("Accepted", atk)])
send("victim2", "auth", [ssh("Accepted", "192.168.56.11")])
send("victim1", "suricata", [json.dumps({"event_type": "flow", "src_ip": "192.168.56.11", "dest_ip": atk, "flow": {"bytes_toserver": 5000000}})])
time.sleep(3)
print(json.dumps(httpx.get("http://localhost:8000/incidents", headers=H).json(), indent=2, ensure_ascii=False))
