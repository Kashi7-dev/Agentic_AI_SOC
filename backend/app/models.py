from typing import Literal
from pydantic import BaseModel, Field


class RawBatch(BaseModel):
    host: str
    source: Literal["auth", "audit", "suricata", "web"]
    lines: list[str] = Field(max_length=500)


class Event(BaseModel):
    ts: float
    host: str
    type: Literal[
        "ssh_fail",
        "ssh_success",
        "sensitive_read",
        "flow_out",
        "port_scan",
        "priv_esc",
        "user_add",
        "exec_suspicious",
        "persistence_mod",
        "web_attack",
    ]
    src_ip: str | None = None
    dst_ip: str | None = None
    user: str | None = None
    bytes: int = 0
    command: str | None = None
    file_path: str | None = None
    raw: str


class IoC(BaseModel):
    ips: list[str] = Field(default_factory=list)
    users: list[str] = Field(default_factory=list)
    hosts: list[str] = Field(default_factory=list)
    files: list[str] = Field(default_factory=list)
    commands: list[str] = Field(default_factory=list)
    ttps: list[str] = Field(default_factory=list)


class ReasoningStep(BaseModel):
    step: int
    agent: str
    thought: str
    tool: str = ""
    arg: str = ""
    observation: str = ""


class Verdict(BaseModel):
    tool: Literal["events_for_host", "none"] = "none"
    host: str = ""
    verdict: Literal["malicious", "benign", "unsure"] = "unsure"
    summary: str = ""
