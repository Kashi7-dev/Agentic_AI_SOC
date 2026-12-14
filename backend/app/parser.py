import ipaddress, json, re, time
from . import config
from .models import Event

SSH = re.compile(r"sshd(?:-session)?\[\d+\]: (Failed|Accepted) (?:password|publickey) for (?:invalid user )?(.*) from (\S+) port \d+ ssh2(?::.*)?$")
USER = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}$")

def valid_ip(s):
    try:
        ipaddress.ip_address(s); return True
    except (ValueError, TypeError):
        return False

def parse(host, source, line):
    """Log là dữ liệu không tin cậy: chỉ lấy trường khớp mẫu."""
    base = {"ts": time.time(), "host": host, "raw": line[:500]}
    if source == "auth" and (m := SSH.search(line.strip())):
        kind, user, ip = m.groups()
        if valid_ip(ip):
            return Event(**base, type="ssh_success" if kind == "Accepted" else "ssh_fail",
                         src_ip=ip, user=user if USER.match(user) else "invalid")
    if source == "audit" and "type=SYSCALL" in line and 'key="sensitive"' in line and "success=yes" in line:
        m = re.search(r'\bAUID="([^"]+)"', line)
        return Event(**base, type="sensitive_read", user=m.group(1) if m else "unknown")
    if source == "suricata":
        try:
            d = json.loads(line)
            n = int(d.get("flow", {}).get("bytes_toserver", 0))
            if d.get("event_type") == "flow" and n >= config.EXFIL_BYTES and valid_ip(d.get("dest_ip")):
                return Event(**base, type="flow_out", src_ip=d.get("src_ip"), dst_ip=d["dest_ip"], bytes=n)
        except (ValueError, AttributeError, TypeError):
            return None
    return None
