"""A stand-in for the GRC team's API. Start it with:

    python -m uvicorn mock_grc:app --host 127.0.0.1 --port 8100
"""
import json
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, ConfigDict

HERE = Path(__file__).parent
ASSETS = json.loads((HERE / "data/mock/assets_profile.json").read_text(encoding="utf-8"))["assets"]
RECEIVED = {}
app = FastAPI(title="Mock GRC API")


class IncidentReport(BaseModel):
    model_config = ConfigDict(extra="forbid")
    incident_id: str
    exercise_run_id: Optional[str]
    target_asset: str
    mitre_technique_id: str
    mttd_sec: Optional[float]
    mttc_sec: Optional[float]
    mttr_sec: Optional[float]
    containment_action: str
    residual_status: str


@app.get("/api/v1/assets/profile")
def assets_profile():
    return {"assets": ASSETS}


@app.post("/api/v1/incidents")
def receive(report: IncidentReport, x_exercise_run_id: Optional[str] = Header(default=None)):
    if report.exercise_run_id != x_exercise_run_id:
        raise HTTPException(422, "X-Exercise-Run-ID does not match exercise_run_id")
    status = "updated" if report.incident_id in RECEIVED else "created"
    RECEIVED[report.incident_id] = report.model_dump()
    return {"incident_id": report.incident_id, "status": status}


@app.get("/api/v1/incidents")
def list_received():
    return list(RECEIVED.values())
