"""The two shapes used everywhere: Event (one log line) and Incident (one attack step)."""
import os
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent


def load_config(path=ROOT / "config.yaml"):
    """Reads config.yaml. Environment variables can change a few settings."""
    cfg = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    cfg["integration"]["grc_url"] = os.environ.get("GRC_URL", cfg["integration"]["grc_url"])
    cfg["integration"]["grc_token"] = os.environ.get("GRC_TOKEN", cfg["integration"]["grc_token"])
    cfg["integration"]["exercise_run_id"] = os.environ.get("EXERCISE_RUN_ID", cfg["integration"]["exercise_run_id"])
    cfg["llm"]["url"] = os.environ.get("LLM_URL", cfg["llm"]["url"])
    if os.environ.get("SIMULATE_ALL"):
        cfg["response"]["live_actions"] = []
    return cfg


@dataclass(frozen=True)
class Event:
    """One log line in the common format, whatever product it came from."""
    event_id: str
    time: datetime              # always UTC
    vendor: str                 # windows, linux, suricata, fortinet, opnsense
    host: str                   # machine that reported it
    action: str                 # login, service_ticket, privilege_use, ...
    outcome: str = ""           # success or failure
    user: str = ""
    src_ip: str = ""
    dst_ip: str = ""
    detail: dict = field(default_factory=dict)
    rule_level: int = 0
    rule_text: str = ""
    synthetic: bool = False     # True for made-up test data


@dataclass
class Incident:
    """One detected attack step, with the evidence that proves it."""
    incident_id: str
    technique: str              # MITRE ATT&CK ID, or ANOMALY
    name: str
    severity: str               # medium, high, critical
    detector: str               # rule or ml
    host: str
    src_ip: str
    start: datetime
    end: datetime
    users: list
    compromised_users: list
    facts: dict                 # numbers and names taken from the events
    reasons: list               # why it was flagged, in plain words
    event_ids: list             # the exact log lines behind the decision
    links: list                 # shared entities used to join steps into a case
    case_id: str = ""
    synthetic: bool = False

    def to_dict(self):
        data = asdict(self)
        data["start"], data["end"] = self.start.isoformat(), self.end.isoformat()
        return data
