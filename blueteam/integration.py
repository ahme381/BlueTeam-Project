"""Data exchange with the GRC and Red teams."""
import csv
import json
from datetime import datetime, timedelta

import requests

from .models import ROOT

CONTAINMENT_STATES = ("done", "undone", "simulated")


def load_assets(cfg):
    """Asset profiles from the GRC API, or from the mock file when no address is set."""
    url = cfg["integration"]["grc_url"]
    if url:
        reply = requests.get(url + "/api/v1/assets/profile", timeout=10)
        reply.raise_for_status()
        assets = reply.json()["assets"]
    else:
        assets = json.loads((ROOT / cfg["integration"]["assets_file"]).read_text(encoding="utf-8"))["assets"]
    return {asset["asset_id"].lower(): asset for asset in assets}


def load_runs(path):
    """Red team runs. Used after detection only, never as input to a detector."""
    with open(path, encoding="utf-8", newline="") as file:
        rows = list(csv.DictReader(file))
    for row in rows:
        row["start"] = datetime.fromisoformat(row["start_utc"])
        row["end"] = datetime.fromisoformat(row["end_utc"])
        if row["start"].tzinfo is None or row["end"] < row["start"]:
            raise ValueError(f"Bad times in run {row['exercise_run_id']}")
    return rows


def matches(incident, run, asset_ip="", grace_seconds=60):
    """Does this incident belong to this run? Compares time, attacker address and target."""
    start, end = datetime.fromisoformat(incident["start"]), datetime.fromisoformat(incident["end"])
    if start > run["end"] + timedelta(seconds=grace_seconds) or end < run["start"]:
        return False
    if incident["src_ip"]:
        return incident["src_ip"] == run["source_ip"]
    return run["target"].lower() in (incident["host"].lower(), asset_ip)


def find_run(incident, runs, asset_ip=""):
    """The one run this incident belongs to, or None. Attack steps can follow each other within
    seconds, so a run of the same technique comes first, then the one that started closest."""
    start = datetime.fromisoformat(incident["start"])
    return min((r for r in runs if matches(incident, r, asset_ip)), default=None,
               key=lambda r: (r["mitre_technique_id"] != incident["technique"], abs(start - r["start"])))


def seconds_between(start, end):
    if not start or not end:
        return None
    return round((datetime.fromisoformat(end) - datetime.fromisoformat(start)).total_seconds(), 1)


def grc_report(incident, actions, runs=()):
    """The JSON that goes to GRC. Times stay empty when they were not measured live."""
    contained = [a for a in actions if a["status"] in CONTAINMENT_STATES]
    real = [a for a in contained if a["status"] in ("done", "undone")]   # undone later still counts
    waiting = [a for a in actions if a["status"] == "pending"]
    finished = [a["finished_at"] for a in real]
    detected = incident["detected_at"]

    if waiting:
        residual = "containment_pending"
    elif real and len(real) == len(actions):
        residual = "contained"
    elif contained:
        residual = "simulated_only"
    else:
        residual = "open"
    asset = incident["asset"]
    run = find_run(incident, runs, asset.get("ip_or_url", ""))
    return {
        "incident_id": incident["incident_id"],
        "exercise_run_id": run["exercise_run_id"] if run else None,
        "target_asset": asset.get("asset_id") or incident["host"],
        "mitre_technique_id": incident["technique"],
        "mttd_sec": seconds_between(incident["start"], detected),
        "mttc_sec": seconds_between(detected, min(finished)) if finished else None,
        "mttr_sec": seconds_between(detected, max(finished)) if residual == "contained" else None,
        "containment_action": ", ".join(
            f"{a['kind']}:{a['target']}" + (" (simulated)" if a["status"] == "simulated" else "")
            for a in contained) or "none",
        "residual_status": residual,
    }


def send_report(report, cfg):
    url = cfg["integration"]["grc_url"]
    if not url:
        raise ValueError("Set integration.grc_url in config.yaml first.")
    headers = {"X-Exercise-Run-ID": report["exercise_run_id"]} if report["exercise_run_id"] else {}
    reply = requests.post(url + "/api/v1/incidents", json=report, headers=headers, timeout=10)
    reply.raise_for_status()
    return reply.json()
