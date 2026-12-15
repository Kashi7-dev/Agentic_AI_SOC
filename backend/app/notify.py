"""Outbound ChatOps / Webhook alerting (Slack, Discord, Telegram, or dry-run log)."""
import os
import threading
import httpx
from . import store

ALERT_WEBHOOK_URL = os.getenv("ALERT_WEBHOOK_URL", "")
TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "")
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "")


def _format_alert(inc: dict, event: str) -> str:
    hosts = ", ".join(inc.get("hosts", {}).keys()) or "none"
    stages = ", ".join(inc.get("stages", []))
    return (
        f"[Agentic AI SOC] {event.upper()} | IP: {inc['ip']} | "
        f"Score: {inc['score']:.0%} | Status: {inc['status']} | "
        f"Hosts: {hosts} | Stages: {stages}"
    )


def _dispatch(text: str):
    if ALERT_WEBHOOK_URL:
        try:
            httpx.post(ALERT_WEBHOOK_URL, json={"text": text, "content": text}, timeout=5.0)
        except httpx.HTTPError as e:
            print("notify webhook:", e)
    if TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID:
        try:
            httpx.post(
                f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage",
                json={"chat_id": TELEGRAM_CHAT_ID, "text": text},
                timeout=5.0,
            )
        except httpx.HTTPError as e:
            print("notify telegram:", e)


def send_alert(inc: dict, event: str = "high_confidence_incident"):
    msg = _format_alert(inc, event)
    channel = (
        "webhook+telegram"
        if ALERT_WEBHOOK_URL and TELEGRAM_BOT_TOKEN
        else "webhook"
        if ALERT_WEBHOOK_URL
        else "telegram"
        if TELEGRAM_BOT_TOKEN
        else "local_audit_only"
    )
    store.add_audit("soc_notifier", f"alert:{channel}", inc["ip"], msg[:280])
    if ALERT_WEBHOOK_URL or (TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID):
        threading.Thread(target=_dispatch, args=(msg,), daemon=True).start()
