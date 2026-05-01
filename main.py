from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from agent.investigator import run_investigation
from agent.memory import setup_collections, save_decision
import uvicorn

app = FastAPI(title="SentinelIQ")

# Allow the React UI to talk to this server
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"]
)

# Store briefs in memory so the UI can fetch them
briefs_store = []


@app.on_event("startup")
def startup():
    """Create KV Store collections when server starts."""
    print("[startup] Setting up Splunk KV Store collections...")
    setup_collections()
    print("[startup] SentinelIQ is ready ✅")


@app.post("/webhook/alert")
def receive_alert(payload: dict):
    """
    Splunk sends alerts here.
    We run the investigation and store the result.
    """
    print(f"\n[webhook] Alert received!")
    brief = run_investigation(payload)
    briefs_store.append(brief)
    return {"status": "investigated", "verdict": brief.get("verdict")}


@app.get("/briefs")
def get_briefs():
    """The UI polls this to get all Case Briefs."""
    return {"briefs": briefs_store}


class DecisionRequest(BaseModel):
    alert_name: str
    verdict:    str
    analyst:    str
    reason:     str
    ips:        list


@app.post("/decision")
def record_decision(req: DecisionRequest):
    """
    Analyst clicks Confirm/Dismiss/Escalate.
    We save their decision to Splunk KV Store.
    """
    save_decision(
        alert_name=req.alert_name,
        verdict=req.verdict,
        analyst=req.analyst,
        reason=req.reason,
        ips=req.ips
    )
    return {"status": "saved"}


@app.get("/health")
def health():
    return {"status": "ok", "briefs_count": len(briefs_store)}


if __name__ == "__main__":
    uvicorn.run("main:app", host="0.0.0.0", port=8001, reload=True)