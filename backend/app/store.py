import json
import sqlite3
import time
from . import config
from .models import Event


def db():
    c = sqlite3.connect(config.DB, timeout=30)
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("PRAGMA synchronous=NORMAL")
    c.execute("CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, ts REAL, data TEXT)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts)")
    c.execute("CREATE TABLE IF NOT EXISTS incidents(ip TEXT PRIMARY KEY, data TEXT)")
    c.execute(
        "CREATE TABLE IF NOT EXISTS audit_log(id INTEGER PRIMARY KEY, ts REAL, actor TEXT, action TEXT, target TEXT, detail TEXT)"
    )
    c.execute("CREATE TABLE IF NOT EXISTS ti_cache(ip TEXT PRIMARY KEY, ts REAL, data TEXT)")
    return c


def add_events(events):
    with db() as c:
        c.executemany(
            "INSERT INTO events(ts,data) VALUES(?,?)",
            [(e.ts, e.model_dump_json()) for e in events],
        )


def recent(window: int | None = None):
    cutoff = time.time() - (window if window is not None else config.WINDOW)
    with db() as c:
        rows = c.execute("SELECT data FROM events WHERE ts>? ORDER BY ts,id", (cutoff,))
        return [Event.model_validate_json(r[0]) for r in rows]


def query_events(host: str | None = None, ip: str | None = None, user: str | None = None, limit: int = 20) -> list[Event]:
    """Query historical events from SQLite (beyond in-memory recent window)."""
    with db() as c:
        rows = c.execute("SELECT data FROM events ORDER BY ts DESC, id DESC LIMIT 1000")
        matched = []
        for (raw,) in rows:
            e = Event.model_validate_json(raw)
            if host and e.host != host:
                continue
            if ip and ip not in (e.src_ip, e.dst_ip):
                continue
            if user and e.user != user:
                continue
            matched.append(e)
            if len(matched) >= limit:
                break
        return list(reversed(matched))


def user_baseline(user: str, src_ip: str) -> dict:
    """Summarize historical login baseline for a user and source IP."""
    with db() as c:
        rows = c.execute("SELECT data FROM events ORDER BY ts DESC LIMIT 2000")
        total_success = 0
        from_ip = 0
        known_ips = set()
        for (raw,) in rows:
            e = Event.model_validate_json(raw)
            if e.type == "ssh_success" and e.user == user:
                total_success += 1
                if e.src_ip:
                    known_ips.add(e.src_ip)
                if e.src_ip == src_ip:
                    from_ip += 1
        return {
            "user": user,
            "src_ip": src_ip,
            "total_ssh_success": total_success,
            "from_this_ip": from_ip,
            "known_ips": sorted(known_ips)[:10],
        }


def prior_incident_count(ip: str) -> int:
    with db() as c:
        row = c.execute("SELECT COUNT(*) FROM incidents WHERE ip=?", (ip,)).fetchone()
        return row[0] if row else 0


def get_ti_cache(ip: str, ttl: int) -> dict | None:
    with db() as c:
        row = c.execute("SELECT ts, data FROM ti_cache WHERE ip=?", (ip,)).fetchone()
        if row and time.time() - row[0] <= ttl:
            return json.loads(row[1])
        return None


def save_ti_cache(ip: str, data_json: str):
    with db() as c:
        c.execute("INSERT OR REPLACE INTO ti_cache VALUES(?,?,?)", (ip, time.time(), data_json))


def threat_intel(ip: str) -> dict:
    from . import ti
    return ti.lookup(ip)


def related_incidents(ip: str, hosts: dict, users: list[str]) -> list[str]:
    """Find other attacker IPs targeting the same host or user (multi-IP campaign correlation)."""
    host_set = set(hosts.keys())
    user_set = set(users)
    related = []
    for inc in incidents():
        if inc["ip"] == ip:
            continue
        inc_hosts = set((inc.get("hosts") or {}).keys())
        inc_users = set((inc.get("iocs") or {}).get("users", []))
        if (host_set & inc_hosts) or (user_set & inc_users):
            related.append(inc["ip"])
    return sorted(related)


def add_audit(actor: str, action: str, target: str, detail: str = ""):
    with db() as c:
        c.execute(
            "INSERT INTO audit_log(ts, actor, action, target, detail) VALUES(?,?,?,?,?)",
            (time.time(), actor, action, target, detail[:300]),
        )


def audit_logs(limit: int = 100) -> list[dict]:
    with db() as c:
        rows = c.execute(
            "SELECT ts, actor, action, target, detail FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [{"ts": r[0], "actor": r[1], "action": r[2], "target": r[3], "detail": r[4]} for r in rows]


def incidents():
    with db() as c:
        return [json.loads(r[0]) for r in c.execute("SELECT data FROM incidents")]


def get(ip):
    with db() as c:
        row = c.execute("SELECT data FROM incidents WHERE ip=?", (ip,)).fetchone()
        return json.loads(row[0]) if row else None


def save(inc):
    with db() as c:
        c.execute("INSERT OR REPLACE INTO incidents VALUES(?,?)", (inc["ip"], json.dumps(inc)))
