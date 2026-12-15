"""Threat Intelligence & GeoIP/ASN enrichment with SQLite caching and offline fallback."""
import ipaddress
import json
import os
import time
import httpx
from . import config, store

ABUSEIPDB_KEY = os.getenv("ABUSEIPDB_KEY", "")
TI_TTL = int(os.getenv("TI_TTL", "86400"))


def lookup(ip: str) -> dict:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return {"ip": ip, "scope": "invalid", "risk": "unknown"}

    base = {
        "ip": ip,
        "whitelisted": ip in config.WHITELIST,
        "internal_asset": ip in config.HOSTS.values(),
        "prior_incidents": store.prior_incident_count(ip),
    }

    if addr.is_private or addr.is_loopback or addr.is_link_local:
        return {**base, "scope": "private", "country": "LAN", "asn": "Private", "abuse_score": 0}
    if not addr.is_global:
        return {**base, "scope": "reserved_or_doc", "country": "TEST-NET", "asn": "Reserved", "abuse_score": 0}

    if cached := store.get_ti_cache(ip, TI_TTL):
        return {**base, **cached, "cached": True}

    enriched = {"scope": "public", "country": "unknown", "asn": "unknown", "proxy_or_hosting": False, "abuse_score": None}
    try:
        r = httpx.get(f"http://ip-api.com/json/{ip}?fields=status,country,as,isp,proxy,hosting", timeout=3.0)
        if r.status_code == 200 and (d := r.json()).get("status") == "success":
            enriched["country"] = d.get("country", "unknown")
            enriched["asn"] = d.get("as") or d.get("isp") or "unknown"
            enriched["proxy_or_hosting"] = bool(d.get("proxy") or d.get("hosting"))
    except httpx.HTTPError:
        pass

    if ABUSEIPDB_KEY:
        try:
            r = httpx.get(
                "https://api.abuseipdb.com/api/v2/check",
                params={"ipAddress": ip, "maxAgeInDays": "90"},
                headers={"Key": ABUSEIPDB_KEY, "Accept": "application/json"},
                timeout=3.0,
            )
            if r.status_code == 200:
                enriched["abuse_score"] = r.json().get("data", {}).get("abuseConfidenceScore")
        except httpx.HTTPError:
            pass

    store.save_ti_cache(ip, json.dumps(enriched))
    return {**base, **enriched, "cached": False}
