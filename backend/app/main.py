import threading
from fastapi import FastAPI, Depends, Header, HTTPException, BackgroundTasks
from . import agent, config, detector, parser, responder, store
from .models import RawBatch

def auth(x_api_key: str = Header("")):
    if x_api_key != config.API_KEY:
        raise HTTPException(401, "Sai API key")

app = FastAPI(title="Agentic AI SOC", dependencies=[Depends(auth)])
lock = threading.Lock()

def process():
    with lock:
        events = store.recent()
        for ip in {e.src_ip for e in events if e.type == "ssh_fail"}:
            if found := detector.analyze(ip, events):
                agent.investigate(found, events)

@app.post("/ingest")
def ingest(batch: RawBatch, bg: BackgroundTasks):
    if batch.host not in config.HOSTS:
        raise HTTPException(400, "Host không xác định")
    events = [e for line in batch.lines if (e := parser.parse(batch.host, batch.source, line))]
    if events:
        store.add_events(events); bg.add_task(process)
    return {"parsed": len(events)}

@app.get("/events")
def events():
    return store.recent()

@app.get("/incidents")
def incidents():
    return store.incidents()

@app.post("/incidents/{ip}/override")
def override(ip: str):
    with lock:
        inc = store.get(ip)
        if not inc:
            raise HTTPException(404, "Không tìm thấy")
        failed = [a["cmd"] for a in inc["actions"]
                  if not responder.run(a["cmd"][0], responder.UNDO[a["cmd"][1]], a["cmd"][2])]
        inc["status"] = "override_failed" if failed else "overridden"
        store.save(inc)
        return {"status": inc["status"], "failed": failed}
