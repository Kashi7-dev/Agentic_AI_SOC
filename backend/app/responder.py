import subprocess
from . import config
from .parser import USER


def run(host, *args):
    cmd = [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=5",
        f"socagent@{config.HOSTS[host]}",
        "sudo",
        "/usr/local/bin/soc-action",
        *args,
    ]
    if config.DRY_RUN:
        return True
    try:
        return subprocess.run(cmd, capture_output=True, timeout=20).returncode == 0
    except subprocess.TimeoutExpired:
        return False


def split_plan(inc):
    """Split planned actions into immediate auto-actions and critical-host HITL approvals."""
    auto_acts = []
    approval_acts = []
    block_targets = [inc["ip"], *inc.get("c2_ips", [])]
    for target_ip in dict.fromkeys(block_targets):
        if target_ip not in config.WHITELIST and target_ip not in config.HOSTS.values():
            auto_acts += [[h, "block", target_ip] for h in config.HOSTS]
    for h, u in inc["hosts"].items():
        if u and u not in config.PROTECTED_USERS and USER.match(u):
            auto_acts.append([h, "lock", u])
        if len(inc["stages"]) > 1 and h in config.HOSTS:
            auto_acts.append([h, "forensics", h])
            cmd = [h, "isolate", config.SOC_IP]
            crit = config.ASSET_CRITICALITY.get(h, "standard")
            if crit == "critical" and not config.AUTO_ISOLATE_CRITICAL:
                approval_acts.append(cmd)
            else:
                auto_acts.append(cmd)
    auto_acts += [[h, "lock", u] for h, u in inc.get("new_users", {}).items() if u not in config.PROTECTED_USERS]
    return auto_acts, approval_acts


def plan(inc):
    auto_acts, approval_acts = split_plan(inc)
    return auto_acts + approval_acts


UNDO = {"block": "unblock", "lock": "unlock", "isolate": "unisolate"}
