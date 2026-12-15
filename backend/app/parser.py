import ipaddress
import json
import re
import time
from datetime import datetime, timezone
from . import config
from .models import Event

SSH = re.compile(
    r"sshd(?:-session)?\[\d+\]: (Failed|Accepted) (?:password|publickey) for (?:invalid user )?(.*) from (\S+) port \d+ ssh2(?::.*)?$"
)
USER = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}$")

PREFIX = r"^(?:\S+ +){1,4}"
SUDO = re.compile(PREFIX + r"sudo(?:\[\d+\])?: +([a-z_][a-z0-9_.-]{0,31}) : .*\bUSER=root\b.*COMMAND=(.+)$")
NEWUSER = re.compile(PREFIX + r"useradd\[\d+\]: new user: name=([a-z_][a-z0-9_.-]{0,31}),")

SUSP_EXEC = re.compile(
    r"(bash\s+-i|/dev/tcp/|nc\s+-e|ncat\s+|(?:curl|wget)\s+[^|]+\|\s*(?:ba)?sh|python\d?\s+-c\s+.*socket)",
    re.IGNORECASE,
)
PERSIST_PATH = re.compile(r"(/\.ssh/authorized_keys|/etc/cron|/etc/systemd/system)", re.IGNORECASE)
WEB_LOG = re.compile(r'^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"([^"]+)"\s+(\d{3})')
WEB_ATTACK = re.compile(
    r"(union\s+select|\.\./\.\./etc/passwd|/bin/(?:ba)?sh|cmd=|shell\.php|%27%20or%201=1)",
    re.IGNORECASE,
)

ISO_TS = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)")
BSD_TS = re.compile(r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})")
AUDIT_TS = re.compile(r"msg=audit\((\d+(?:\.\d+)?):")
AUDIT_PATH = re.compile(r'\bname="([^"]+)"')


def valid_ip(s):
    try:
        ipaddress.ip_address(s)
        return True
    except (ValueError, TypeError):
        return False


def _parse_iso(ts_str: str) -> float | None:
    try:
        s = ts_str.replace("Z", "+00:00")
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        return None


def _parse_ts(line: str, source: str, parsed_json: dict | None = None) -> float:
    if source == "suricata" and parsed_json and isinstance(parsed_json.get("timestamp"), str):
        if ts := _parse_iso(parsed_json["timestamp"]):
            return ts
    if source == "audit":
        if m := AUDIT_TS.search(line):
            return float(m.group(1))
    if m := ISO_TS.match(line):
        if ts := _parse_iso(m.group(1)):
            return ts
    if m := BSD_TS.match(line):
        try:
            now = datetime.now()
            dt = datetime.strptime(f"{now.year} {m.group(1)}", "%Y %b %d %H:%M:%S")
            return dt.timestamp()
        except ValueError:
            pass
    return time.time()


def parse(host, source, line):
    """Log is untrusted data: extract only regex/JSON-validated fields."""
    stripped = line.strip()
    if not stripped:
        return None
    if source == "auth":
        ts = _parse_ts(stripped, source)
        base = {"ts": ts, "host": host, "raw": line[:500]}
        if m := SSH.search(stripped):
            kind, user, ip = m.groups()
            if valid_ip(ip):
                return Event(
                    **base,
                    type="ssh_success" if kind == "Accepted" else "ssh_fail",
                    src_ip=ip,
                    user=user if USER.match(user) else "invalid",
                )
        if m := SUDO.search(stripped):
            cmd = m.group(2).strip()[:200]
            etype = "exec_suspicious" if SUSP_EXEC.search(cmd) else "priv_esc"
            return Event(**base, type=etype, user=m.group(1), command=cmd)
        if m := NEWUSER.search(stripped):
            return Event(**base, type="user_add", user=m.group(1))
    if source == "audit":
        ts = _parse_ts(stripped, source)
        m_user = re.search(r'\bAUID="([^"]+)"', line)
        user = m_user.group(1) if m_user and USER.match(m_user.group(1)) else "unknown"
        p = AUDIT_PATH.search(line)
        fpath = p.group(1)[:200] if p else None
        if "type=SYSCALL" in line and 'key="sensitive"' in line and "success=yes" in line:
            return Event(
                ts=ts,
                host=host,
                type="sensitive_read",
                user=user,
                file_path=fpath or "/srv/secret",
                raw=line[:500],
            )
        if ("key=\"persistence\"" in line or (fpath and PERSIST_PATH.search(fpath))) and "success=yes" in line:
            return Event(
                ts=ts,
                host=host,
                type="persistence_mod",
                user=user,
                file_path=fpath,
                raw=line[:500],
            )
        if "type=EXECVE" in line and (m_exec := SUSP_EXEC.search(line)):
            return Event(
                ts=ts,
                host=host,
                type="exec_suspicious",
                user=user,
                command=m_exec.group(0)[:200],
                raw=line[:500],
            )
    if source == "web":
        if m := WEB_LOG.match(stripped):
            ip, ts_str, req, _ = m.groups()
            if valid_ip(ip) and WEB_ATTACK.search(req):
                try:
                    ts = datetime.strptime(ts_str, "%d/%b/%Y:%H:%M:%S %z").timestamp()
                except ValueError:
                    ts = time.time()
                return Event(ts=ts, host=host, type="web_attack", src_ip=ip, command=req[:200], raw=line[:500])
    if source == "suricata":
        try:
            d = json.loads(line)
            ts = _parse_ts(stripped, source, d)
            base = {"ts": ts, "host": host, "raw": line[:500]}
            if (
                d.get("event_type") == "alert"
                and "SCAN" in d["alert"]["signature"].upper()
                and valid_ip(d.get("src_ip"))
            ):
                return Event(**base, type="port_scan", src_ip=d["src_ip"], dst_ip=d.get("dest_ip"))
            n = int(d.get("flow", {}).get("bytes_toserver", 0))
            if d.get("event_type") == "flow" and n >= config.EXFIL_BYTES and valid_ip(d.get("dest_ip")):
                return Event(**base, type="flow_out", src_ip=d.get("src_ip"), dst_ip=d["dest_ip"], bytes=n)
        except (ValueError, AttributeError, TypeError, KeyError):
            return None
    return None
