import json, sqlite3, time
from . import config
from .models import Event

def db():
    c = sqlite3.connect(config.DB)
    c.execute("CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, ts REAL, data TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS incidents(ip TEXT PRIMARY KEY, data TEXT)")
    return c

def add_events(events):
    with db() as c:
        c.executemany("INSERT INTO events(ts,data) VALUES(?,?)", [(e.ts, e.model_dump_json()) for e in events])

def recent():
    with db() as c:
        rows = c.execute("SELECT data FROM events WHERE ts>? ORDER BY ts,id", (time.time() - config.WINDOW,))
        return [Event.model_validate_json(r[0]) for r in rows]

def incidents():
    with db() as c:
        return [json.loads(r[0]) for r in c.execute("SELECT data FROM incidents")]

def get(ip):
    return next((i for i in incidents() if i["ip"] == ip), None)

def save(inc):
    with db() as c:
        c.execute("INSERT OR REPLACE INTO incidents VALUES(?,?)", (inc["ip"], json.dumps(inc)))
