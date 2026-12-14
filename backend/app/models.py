from typing import Literal
from pydantic import BaseModel, Field

class RawBatch(BaseModel):
    host: str
    source: Literal["auth", "audit", "suricata"]
    lines: list[str] = Field(max_length=500)

class Event(BaseModel):
    ts: float
    host: str
    type: Literal["ssh_fail", "ssh_success", "sensitive_read", "flow_out"]
    src_ip: str | None = None
    dst_ip: str | None = None
    user: str | None = None
    bytes: int = 0
    raw: str

class Verdict(BaseModel):
    tool: Literal["events_for_host", "none"] = "none"
    host: str = ""
    verdict: Literal["malicious", "benign", "unsure"] = "unsure"
    summary: str = ""
