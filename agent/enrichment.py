import requests
import os
from dotenv import load_dotenv

load_dotenv()

ABUSEIPDB_KEY = os.getenv("ABUSEIPDB_KEY")
OTX_KEY       = os.getenv("OTX_KEY")


def check_abuseipdb(ip: str) -> dict:
    """Check an IP against AbuseIPDB. Returns abuse score + reports."""
    try:
        response = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={
                "Key": ABUSEIPDB_KEY,
                "Accept": "application/json"
            },
            params={
                "ipAddress": ip,
                "maxAgeInDays": "90"
            },
            timeout=10
        )
        data = response.json().get("data", {})
        return {
            "ip": ip,
            "abuse_score": data.get("abuseConfidenceScore", 0),
            "total_reports": data.get("totalReports", 0),
            "country": data.get("countryCode", "Unknown"),
            "isp": data.get("isp", "Unknown"),
            "is_tor": data.get("isTor", False)
        }
    except Exception as e:
        print(f"[enrichment] AbuseIPDB error for {ip}: {e}")
        return {"ip": ip, "abuse_score": 0, "error": str(e)}


def check_otx(ip: str) -> dict:
    """Check an IP against AlienVault OTX for threat intel."""
    try:
        response = requests.get(
            f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general",
            headers={"X-OTX-API-KEY": OTX_KEY},
            timeout=10
        )
        data = response.json()
        pulse_count = data.get("pulse_info", {}).get("count", 0)
        pulses = data.get("pulse_info", {}).get("pulses", [])

        # Get names of threat pulses if any exist
        threat_names = [p.get("name", "") for p in pulses[:3]]

        return {
            "ip": ip,
            "pulse_count": pulse_count,
            "threat_names": threat_names,
            "reputation": data.get("reputation", 0)
        }
    except Exception as e:
        print(f"[enrichment] OTX error for {ip}: {e}")
        return {"ip": ip, "pulse_count": 0, "error": str(e)}


def enrich_ip(ip: str) -> dict:
    """Run both AbuseIPDB and OTX checks on one IP and combine results."""
    print(f"[enrichment] Checking IP: {ip}")
    abuse  = check_abuseipdb(ip)
    otx    = check_otx(ip)
    return {
        "ip": ip,
        "abuseipdb": abuse,
        "otx": otx,
        "verdict": "MALICIOUS" if abuse.get("abuse_score", 0) > 50
                   else "SUSPICIOUS" if abuse.get("abuse_score", 0) > 20
                   else "CLEAN"
    }


def enrich_all(ips: list) -> list:
    """Enrich a list of IPs. Called by the investigator."""
    return [enrich_ip(ip) for ip in ips if ip]