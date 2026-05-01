import requests
import json
import os
from dotenv import load_dotenv

load_dotenv()

MCP_ENDPOINT = os.getenv("SPLUNK_MCP_ENDPOINT")
MCP_TOKEN    = os.getenv("SPLUNK_MCP_TOKEN")

headers = {
    "Authorization": f"Bearer {MCP_TOKEN}",
    "Content-Type": "application/json"
}

payload = {
    "jsonrpc": "2.0",
    "id": "1",
    "method": "tools/call",
    "params": {
        "name": "splunk_run_query",
        "arguments": {
            "query": "search index=main sourcetype=sysmon | head 5"
        }
    }
}

print("Connecting to MCP Server...")
print(f"Endpoint: {MCP_ENDPOINT}")

response = requests.post(
    MCP_ENDPOINT,
    headers=headers,
    json=payload,
    verify=False  # self-signed cert on local Splunk
)

print(f"\nStatus code: {response.status_code}")
print(f"\nResponse:")
print(json.dumps(response.json(), indent=2))