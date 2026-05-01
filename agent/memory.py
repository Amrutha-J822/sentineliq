import requests
import json
import os
import urllib3
from datetime import datetime
from dotenv import load_dotenv

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
load_dotenv()

SPLUNK_HOST = os.getenv("SPLUNK_HOST", "localhost")
SPLUNK_PORT = os.getenv("SPLUNK_PORT", "8089")
SPLUNK_USER = os.getenv("SPLUNK_USER")
SPLUNK_PASS = os.getenv("SPLUNK_PASS")

AUTH     = (SPLUNK_USER, SPLUNK_PASS)
BASE_URL = f"https://{SPLUNK_HOST}:{SPLUNK_PORT}/servicesNS/nobody/search/storage/collections/data"

DECISIONS_COLL = "analyst_decisions"
FP_COLL        = "fp_patterns"


def setup_collections():
    """Create KV Store collections if they don't exist yet."""
    config_url = f"https://{SPLUNK_HOST}:{SPLUNK_PORT}/servicesNS/nobody/search/storage/collections/config"

    for name in [DECISIONS_COLL, FP_COLL]:
        response = requests.post(
            config_url,
            data={"name": name},
            auth=AUTH,
            verify=False
        )
        if response.status_code in [200, 201]:
            print(f"[memory] Created collection: {name}")
        elif response.status_code == 409:
            print(f"[memory] Collection already exists: {name}")
        else:
            print(f"[memory] Collection {name} status: {response.status_code}")


def save_decision(alert_name: str, verdict: str,
                  analyst: str, reason: str, ips: list):
    """Save an analyst decision to KV Store."""
    record = {
        "alert_name": alert_name,
        "verdict":    verdict,
        "analyst":    analyst,
        "reason":     reason,
        "ips":        ", ".join(ips),
        "timestamp":  datetime.utcnow().isoformat()
    }
    response = requests.post(
        f"{BASE_URL}/{DECISIONS_COLL}",
        json=record,
        auth=AUTH,
        verify=False
    )
    print(f"[memory] Saved decision: {verdict} — status {response.status_code}")

    # Also update the false positive tracker
    _update_fp_tracker(alert_name, verdict, reason)


def lookup_memory(alert_name: str) -> list:
    """Look up past analyst decisions for this alert type."""
    response = requests.get(
        f"{BASE_URL}/{DECISIONS_COLL}",
        params={
            "query": json.dumps({"alert_name": alert_name}),
            "output_mode": "json"
        },
        auth=AUTH,
        verify=False
    )
    decisions = response.json() if response.status_code == 200 else []
    return decisions[-5:] if decisions else []  # return last 5


def _update_fp_tracker(alert_name: str, verdict: str, reason: str):
    """Track FP/TP counts per alert type."""
    existing = requests.get(
        f"{BASE_URL}/{FP_COLL}",
        params={"query": json.dumps({"_key": alert_name}), "output_mode": "json"},
        auth=AUTH, verify=False
    ).json()

    if existing:
        rec = existing[0]
        rec["fp_count"] = rec.get("fp_count", 0) + (1 if verdict == "FALSE_POSITIVE" else 0)
        rec["tp_count"] = rec.get("tp_count", 0) + (1 if verdict == "TRUE_POSITIVE" else 0)
        rec["last_reason"]  = reason
        rec["last_updated"] = datetime.utcnow().isoformat()
        requests.post(
            f"{BASE_URL}/{FP_COLL}/{alert_name}",
            json=rec, auth=AUTH, verify=False
        )
    else:
        requests.post(
            f"{BASE_URL}/{FP_COLL}",
            json={
                "_key":        alert_name,
                "alert_name":  alert_name,
                "fp_count":    1 if verdict == "FALSE_POSITIVE" else 0,
                "tp_count":    1 if verdict == "TRUE_POSITIVE" else 0,
                "last_reason": reason,
                "last_updated": datetime.utcnow().isoformat()
            },
            auth=AUTH, verify=False
        )