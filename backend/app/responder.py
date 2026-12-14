import subprocess
from . import config
from .parser import USER

def run(host, *args):
    cmd = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5",
           f"socagent@{config.HOSTS[host]}", "sudo", "/usr/local/bin/soc-action", *args]
    if config.DRY_RUN:
        return True
    try:
        return subprocess.run(cmd, capture_output=True, timeout=20).returncode == 0
    except subprocess.TimeoutExpired:
        return False

def plan(inc):
    acts = []
    if inc["ip"] not in config.WHITELIST and inc["ip"] not in config.HOSTS.values():
        acts += [[h, "block", inc["ip"]] for h in config.HOSTS]
    for h, u in inc["hosts"].items():
        if u and u not in config.PROTECTED_USERS and USER.match(u):
            acts.append([h, "lock", u])
        if len(inc["stages"]) > 1 and h in config.HOSTS:
            acts.append([h, "isolate", config.SOC_IP])
    return acts

UNDO = {"block": "unblock", "lock": "unlock", "isolate": "unisolate"}
