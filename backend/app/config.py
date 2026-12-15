import json
import os

API_KEY = os.getenv("API_KEY", "change-me")
INGEST_KEY = os.getenv("INGEST_KEY", API_KEY)
HOSTS = json.loads(os.getenv("HOSTS", '{"victim1":"192.168.56.11","victim2":"192.168.56.12"}'))
ASSET_CRITICALITY = json.loads(
    os.getenv("ASSET_CRITICALITY", '{"victim1":"critical","victim2":"standard"}')
)
AUTO_ISOLATE_CRITICAL = os.getenv("AUTO_ISOLATE_CRITICAL", "0") == "1"
SOC_IP = os.getenv("SOC_IP", "192.168.56.1")
WHITELIST = set(filter(None, os.getenv("WHITELIST", SOC_IP).split(",")))
BLOCK_TTL = int(os.getenv("BLOCK_TTL", "3600"))
WL_FILE = os.getenv("DB", "soc.db") + ".whitelist"
if os.path.exists(WL_FILE):
    WHITELIST |= set(json.load(open(WL_FILE)))
PROTECTED_USERS = {"root", "socagent", "ubuntu", "invalid", "unknown"}
DRY_RUN = os.getenv("DRY_RUN", "1") == "1"
THRESHOLD = 0.85
LLM_TRIAGE_MIN = float(os.getenv("LLM_TRIAGE_MIN", "0.45"))
WINDOW = int(os.getenv("WINDOW", "1800"))
FAIL_MIN = int(os.getenv("FAIL_MIN", "5"))
EXFIL_BYTES = int(os.getenv("EXFIL_BYTES", "1000000"))
OLLAMA_URL = os.getenv("OLLAMA_URL", "http://localhost:11434")
MODEL = os.getenv("OLLAMA_MODEL", "qwen3:8b")
DB = os.getenv("DB", "soc.db")
