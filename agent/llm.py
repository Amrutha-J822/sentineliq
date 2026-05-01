import os
import json
import anthropic
from dotenv import load_dotenv

load_dotenv()

client = anthropic.Anthropic(api_key=os.getenv("ANTHROPIC_API_KEY"))

SYSTEM_PROMPT = """You are SentinelIQ, an expert SOC analyst AI assistant.
You receive raw alert data, Splunk log context, and IP threat intelligence.
You must analyze everything and return ONLY a valid JSON object — no markdown, no explanation, just the JSON.

Return exactly this structure:
{
  "verdict": "TRUE_POSITIVE" or "FALSE_POSITIVE" or "NEEDS_REVIEW",
  "confidence": a number 0-100,
  "summary": "2 sentences in plain English explaining exactly what happened and why this verdict",
  "mitre_tactic": "e.g. TA0008 Lateral Movement",
  "mitre_technique": "e.g. T1021.002 Remote Services: SMB",
  "key_evidence": ["most important finding", "second finding", "third finding"],
  "key_questions": ["first question analyst should answer", "second question", "third question"],
  "recommended_action": "one specific next step for the analyst"
}"""


def generate_case_brief(alert: dict, splunk_context: list,
                         enrichment: list, memory: list) -> dict:
    """Send all evidence to Claude and get back a structured Case Brief."""

    user_message = f"""
Analyze this security alert and all supporting evidence. Return your JSON verdict.

ALERT:
{json.dumps(alert, indent=2)}

SPLUNK LOG CONTEXT (recent events from Splunk):
{json.dumps(splunk_context, indent=2)}

IP THREAT INTELLIGENCE (AbuseIPDB + OTX results):
{json.dumps(enrichment, indent=2)}

PAST ANALYST DECISIONS ON SIMILAR ALERTS:
{json.dumps(memory, indent=2)}
"""

    print("[llm] Sending evidence to Claude for analysis...")

    response = client.messages.create(
        model="claude-sonnet-4-5",
        max_tokens=1024,
        system=SYSTEM_PROMPT,
        messages=[{"role": "user", "content": user_message}]
    )

    raw = response.content[0].text
    print(f"[llm] Claude responded ({len(raw)} chars)")

    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        # If Claude added markdown fences, strip them
        cleaned = raw.replace("```json", "").replace("```", "").strip()
        return json.loads(cleaned)