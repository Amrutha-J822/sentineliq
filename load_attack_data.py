import requests
import json
import os
import urllib3
urllib3.disable_warnings()

from dotenv import load_dotenv
load_dotenv()

HEC_TOKEN = os.getenv("SPLUNK_HEC_TOKEN")
HEC_URL   = "https://localhost:8088/services/collector/event"
HEADERS   = {"Authorization": f"Splunk {HEC_TOKEN}"}

# Realistic sysmon-style attack events simulating chaos ransomware behavior
# Based on actual T1486 (Data Encrypted for Impact) + T1059 (Command Execution)
events = [
    {
        "EventID": "1", "EventType": "ProcessCreate",
        "Image": "C:\\Windows\\System32\\cmd.exe",
        "CommandLine": "cmd.exe /c vssadmin delete shadows /all /quiet",
        "User": "ATTACKPC\\Administrator",
        "ParentImage": "C:\\chaos_ransomware.exe",
        "src_ip": "185.220.101.45",
        "dest_ip": "192.168.1.10",
        "action": "process_create",
        "severity": "critical",
        "description": "Shadow copy deletion - ransomware pre-encryption step"
    },
    {
        "EventID": "3", "EventType": "NetworkConnect",
        "Image": "C:\\chaos_ransomware.exe",
        "DestinationIp": "185.220.101.45",
        "DestinationPort": "443",
        "User": "ATTACKPC\\Administrator",
        "src_ip": "192.168.1.10",
        "dest_ip": "185.220.101.45",
        "action": "network_connect",
        "severity": "critical",
        "description": "Ransomware C2 communication to known Tor exit node"
    },
    {
        "EventID": "1", "EventType": "ProcessCreate",
        "Image": "C:\\Windows\\System32\\powershell.exe",
        "CommandLine": "powershell -enc JABjAGwAaQBlAG4AdA...",
        "User": "ATTACKPC\\jsmith",
        "src_ip": "185.220.101.45",
        "dest_ip": "192.168.1.10",
        "action": "powershell_encoded",
        "severity": "high",
        "description": "Encoded PowerShell execution - common malware delivery"
    },
    {
        "EventID": "11", "EventType": "FileCreate",
        "Image": "C:\\chaos_ransomware.exe",
        "TargetFilename": "C:\\Users\\jsmith\\Documents\\README_DECRYPT.txt",
        "User": "ATTACKPC\\jsmith",
        "src_ip": "185.220.101.45",
        "action": "file_create",
        "severity": "critical",
        "description": "Ransom note dropped - encryption complete"
    },
    {
        "EventID": "12", "EventType": "RegistryEvent",
        "Image": "C:\\chaos_ransomware.exe",
        "TargetObject": "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\chaos",
        "User": "ATTACKPC\\Administrator",
        "src_ip": "185.220.101.45",
        "action": "registry_persistence",
        "severity": "high",
        "description": "Ransomware persistence via registry run key"
    },
    {
        "EventID": "1", "EventType": "ProcessCreate",
        "Image": "C:\\Windows\\System32\\net.exe",
        "CommandLine": "net stop \"Windows Defender\"",
        "User": "ATTACKPC\\Administrator",
        "src_ip": "185.220.101.45",
        "action": "defense_evasion",
        "severity": "critical",
        "description": "Antivirus disabled before encryption"
    },
    {
        "EventID": "3", "EventType": "NetworkConnect",
        "Image": "C:\\chaos_ransomware.exe",
        "DestinationIp": "45.153.160.2",
        "DestinationPort": "8080",
        "User": "ATTACKPC\\jsmith",
        "src_ip": "192.168.1.10",
        "dest_ip": "45.153.160.2",
        "action": "lateral_movement",
        "severity": "high",
        "description": "Lateral movement attempt to secondary C2"
    },
    {
        "EventID": "8", "EventType": "CreateRemoteThread",
        "Image": "C:\\chaos_ransomware.exe",
        "TargetImage": "C:\\Windows\\System32\\lsass.exe",
        "User": "ATTACKPC\\Administrator",
        "src_ip": "185.220.101.45",
        "action": "credential_dump",
        "severity": "critical",
        "description": "LSASS memory access - credential harvesting"
    }
]

print(f"Loading {len(events)} attack events into Splunk...")

for i, event in enumerate(events):
    payload = {
        "event": event,
        "sourcetype": "sysmon",
        "index": "main",
        "host": "ATTACKPC"
    }
    r = requests.post(HEC_URL, headers=HEADERS,
                      json=payload, verify=False)
    if r.status_code == 200:
        print(f"  ✅ Event {i+1}/{len(events)}: {event['description'][:50]}")
    else:
        print(f"  ❌ Event {i+1} failed: {r.status_code} {r.text}")

print("\n✅ Done! Attack data loaded into Splunk.")
print("These events simulate a Chaos Ransomware attack:")
print("  - C2 communication from IP 185.220.101.45")
print("  - Shadow copy deletion")
print("  - Credential dumping via LSASS")
print("  - Ransomware persistence")
