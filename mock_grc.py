"""A stand-in for the GRC team's API. Start it with:

    python -m uvicorn mock_grc:app --host 127.0.0.1 --port 8100
"""
import json
from pathlib import Path
from typing import Literal, Optional

from fastapi import FastAPI, Header, HTTPException, Response
from pydantic import BaseModel, ConfigDict, Field

HERE = Path(__file__).parent
ASSETS = json.loads((HERE / "data/mock/assets_profile.json").read_text(encoding="utf-8"))["assets"]
RECEIVED = {}
app = FastAPI(title="Mock GRC API")


class IncidentReport(BaseModel):
    """The format in grc/contracts/schemas/incident.schema.json of the team repository."""
    model_config = ConfigDict(extra="forbid")
    incident_id: str = Field(pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
    exercise_run_id: str = Field(pattern=r"^RUN-\d{4}-\d{3}$")
    target_asset: str = Field(pattern=r"^AST-\d{3}$")
    mitre_technique_id: str = Field(pattern=r"^T\d{4}(\.\d{3})?$")
    mttd_sec: Optional[int] = Field(ge=0)
    mttc_sec: Optional[int] = Field(ge=0)
    mttr_sec: Optional[int] = Field(ge=0)
    containment_action: Optional[str]
    residual_status: Literal["open", "mitigated", "retest_pending", "closed"]
    incident_status: Optional[Literal["suspected", "confirmed", "contained", "recovered"]] = None
    version: int = Field(ge=1)
    timestamp: str


@app.get("/api/v1/assets/profile")
def assets_profile():
    return {"assets": ASSETS}


@app.post("/api/v1/incidents", status_code=201)
def receive(report: IncidentReport, response: Response, x_exercise_run_id: Optional[str] = Header(default=None)):
    if report.exercise_run_id != x_exercise_run_id:
        raise HTTPException(422, "X-Exercise-Run-ID does not match exercise_run_id")
    old, new = RECEIVED.get(report.incident_id), report.model_dump()
    if old == new:
        response.status_code = 200
        return {"id": report.incident_id, "status": "duplicate_ignored"}
    if old and report.version <= old["version"]:
        raise HTTPException(409, "A newer version is already stored")
    RECEIVED[report.incident_id] = new
    return {"id": report.incident_id, "status": "accepted"}


@app.get("/api/v1/incidents")
def list_received():
    return list(RECEIVED.values())
