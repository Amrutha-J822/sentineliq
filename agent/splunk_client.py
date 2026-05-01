import requests
import json
import os
import urllib3
from dotenv import load_dotenv

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
load_dotenv()

MCP_ENDPOINT = os.getenv("SPLUNK_MCP_ENDPOINT")
MCP_TOKEN    = os.getenv("SPLUNK_MCP_TOKEN")

HEADERS = {
    "Authorization": f"Bearer {MCP_TOKEN}",
    "Content-Type": "application/json"
}

def run_splunk_query(spl: str) -> list:
    """Run a SPL query on Splunk via MCP and return results."""
    payload = {
        "jsonrpc": "2.0",
        "id": "1",
        "method": "tools/call",
        "params": {
            "name": "splunk_run_query",
            "arguments": {
                "query": spl
            }
        }
    }

    try:
        response = requests.post(
            MCP_ENDPOINT,
            headers=HEADERS,
            json=payload,
            verify=False,
            timeout=30
        )
        data = response.json()

        # Pull results out of the nested response
        content = data.get("result", {}).get("content", [])
        if content and content[0].get("type") == "text":
            inner = json.loads(content[0]["text"])
            return inner.get("results", [])
        return []

    except Exception as e:
        print(f"[splunk_client] Error: {e}")
        return []


def get_events_for_ip(ip: str) -> list:
    """Get all events involving a specific IP in the last 24 hours."""
    return run_splunk_query(
        f'search index=main ("{ip}") earliest=-24h | head 20'
    )


def get_events_for_user(user: str) -> list:
    """Get login/auth events for a specific user in the last 7 days."""
    return run_splunk_query(
        f'search index=main ("{user}") earliest=-7d | head 20'
    )


def get_recent_events() -> list:
    """Get the most recent 10 events — used for general context."""
    return run_splunk_query(
        'search index=main earliest=-1h | head 10'
    )