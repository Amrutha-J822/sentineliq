import re
import json
from agent.splunk_client import get_events_for_ip, get_events_for_user, get_recent_events
from agent.enrichment    import enrich_all
from agent.memory        import lookup_memory
from agent.llm           import generate_case_brief


def extract_ips(text: str) -> list:
    """Pull all IP addresses out of a string using regex."""
    pattern = r'\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b'
    ips = re.findall(pattern, text)
    # Remove localhost and internal IPs for enrichment
    filtered = [ip for ip in set(ips)
                if not ip.startswith("127.")
                and not ip.startswith("192.168.")
                and not ip.startswith("10.")
                and not ip.startswith("172.")]
    return filtered


def run_investigation(alert: dict) -> dict:
    """
    The 6-step SentinelIQ investigation loop.
    Takes an alert dict, returns a complete Case Brief dict.
    """
    alert_name = alert.get("search_name", "Unknown Alert")
    raw_event  = json.dumps(alert)

    print(f"\n{'='*50}")
    print(f"[investigator] Starting investigation: {alert_name}")
    print(f"{'='*50}")

    # ── Step 1: Extract IOCs from the alert ──────────────────
    print("[1/5] Extracting IOCs from alert...")
    ips = extract_ips(raw_event)
    user = alert.get("result", {}).get("user", "")
    print(f"      Found IPs: {ips}")
    print(f"      Found user: {user}")

    # ── Step 2: Pull context from Splunk ─────────────────────
    print("[2/5] Pulling context from Splunk via MCP...")
    splunk_context = []

    if ips:
        for ip in ips[:2]:  # check top 2 IPs
            events = get_events_for_ip(ip)
            splunk_context.extend(events)
            print(f"      Got {len(events)} events for IP {ip}")

    if user:
        events = get_events_for_user(user)
        splunk_context.extend(events)
        print(f"      Got {len(events)} events for user {user}")

    if not splunk_context:
        splunk_context = get_recent_events()
        print(f"      Got {len(splunk_context)} recent events (fallback)")

    # ── Step 3: Enrich IOCs ───────────────────────────────────
    print("[3/5] Enriching IPs with AbuseIPDB + OTX...")
    enrichment = enrich_all(ips) if ips else []
    print(f"      Enriched {len(enrichment)} IPs")

    # ── Step 4: Check institutional memory ───────────────────
    print("[4/5] Checking institutional memory...")
    memory = lookup_memory(alert_name)
    print(f"      Found {len(memory)} past decisions")

    # ── Step 5: Claude synthesizes the Case Brief ─────────────
    print("[5/5] Claude is analyzing all evidence...")
    brief = generate_case_brief(
        alert=alert,
        splunk_context=splunk_context[:10],  # cap at 10 events to save tokens
        enrichment=enrichment,
        memory=memory
    )

    # Add metadata to the brief
    brief["alert_name"]  = alert_name
    brief["ips_found"]   = ips
    brief["memory_hits"] = memory

    print(f"\n✅ Investigation complete!")
    print(f"   Verdict:    {brief.get('verdict')}")
    print(f"   Confidence: {brief.get('confidence')}%")
    print(f"   Summary:    {brief.get('summary', '')[:80]}...")

    return brief