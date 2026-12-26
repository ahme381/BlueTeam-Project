"""Data exchange with the GRC and Red teams."""
import csv
import hashlib
import json
import uuid
from datetime import datetime, timedelta

import requests

from .models import ROOT

CONTAINMENT_STATES = ("done", "undone", "simulated")


def load_assets(cfg):
    """Returns (assets by machine name, note). The note is empty when everything is normal.

    Detection must go on when GRC is down, so its last good answer is used, then our own file."""
    settings = cfg["integration"]
    local = json.loads((ROOT / settings["assets_file"]).read_text(encoding="utf-8"))["assets"]
    if not settings["grc_url"]:
        return by_name(local, cfg), ""
    cache = ROOT / settings["assets_cache"]
    try:
        reply = requests.get(settings["grc_url"] + "/api/v1/assets/profile", headers=login(cfg), timeout=5)
        reply.raise_for_status()
        answer = reply.json()
        received = answer["assets"] if isinstance(answer, dict) else answer
        assets = by_name(received, cfg, local)
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.write_text(json.dumps(received), encoding="utf-8")
        return assets, ""
    except (requests.RequestException, ValueError, KeyError, TypeError, AttributeError) as error:
        problem = f"GRC gave no usable asset list ({type(error).__name__})."
    try:
        return by_name(json.loads(cache.read_text(encoding="utf-8")), cfg, local), f"{problem} Using its last good answer."
    except (OSError, ValueError):
        return by_name(local, cfg), f"{problem} Using our own asset file."


def login(cfg):
    token = cfg["integration"]["grc_token"]
    return {"Authorization": f"Bearer {token}"} if token else {}


def by_name(assets, cfg, local=()):
    """GRC numbers its assets (AST-005), our events use machine names (dc01)."""
    names = {number: name for name, number in cfg["integration"]["asset_ids"].items()}
    addresses = {a["asset_id"].lower(): a["ip_or_url"] for a in local}
    result = {}
    for asset in assets:
        name = (asset.get("hostname") or names.get(asset["asset_id"], asset["asset_id"])).split(".")[0].lower()
        result[name] = {**asset, "ip_or_url": asset.get("ip_or_url") or addresses.get(name, "")}
    return result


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
    """Posts one report. Returns what GRC did with it."""
    headers = {**login(cfg), "X-Exercise-Run-ID": report["exercise_run_id"]}
    reply = requests.post(cfg["integration"]["grc_url"] + "/api/v1/incidents", json=report, headers=headers, timeout=10)
    if reply.status_code >= 400:
        return f"refused ({reply.status_code}): {reply.text[:200]}"
    return reply.json()["status"]


def to_contract(report, actions, cfg):
    """Our report in the format all three courses agreed on (grc/contracts/schemas/incident.schema.json).
    Returns (body, reason). One of them is empty: the reason says why a report cannot be sent."""
    run_id = report["exercise_run_id"] or cfg["integration"]["exercise_run_id"]
    if not run_id:
        return None, "it matches no exercise run"
    if report["mitre_technique_id"] == "ANOMALY":
        return None, "unusual activity has no MITRE number, an analyst reviews it first"
    asset_id = cfg["integration"]["asset_ids"].get(report["target_asset"].upper(), report["target_asset"])
    if not asset_id.startswith("AST-"):
        return None, f"{asset_id} is not in the GRC register"

    def whole(seconds):
        return None if seconds is None or seconds < 0 else round(seconds)

    contained = report["residual_status"] == "contained"
    person = any(a["decided_by"] and a["status"] in ("done", "undone") for a in actions)
    return {
        # The same incident always gets the same UUID, so GRC sees an update and not a second incident.
        "incident_id": str(uuid.UUID(bytes=hashlib.sha256(report["incident_id"].encode()).digest()[:16], version=4)),
        "exercise_run_id": run_id,
        "target_asset": asset_id,
        "mitre_technique_id": report["mitre_technique_id"],
        "mttd_sec": whole(report["mttd_sec"]),
        "mttc_sec": whole(report["mttc_sec"]),
        "mttr_sec": whole(report["mttr_sec"]),
        "containment_action": None if report["containment_action"] == "none" else report["containment_action"],
        # Contained is not fixed: only a new test of the weakness can close it.
        "residual_status": "retest_pending" if contained else "open",
        "incident_status": "contained" if contained else "confirmed" if person else "suspected",
    }, ""


def send_all(reports, store, cfg):
    """Sends every report and returns one line for each. A second click sends no duplicates."""
    if not cfg["integration"]["grc_url"]:
        raise ValueError("Set integration.grc_url in config.yaml first.")
    lines = []
    for report in reports:
        body, reason = to_contract(report, store.actions(report["incident_id"]), cfg)
        try:
            result = f"not sent, {reason}" if reason else send_report(store.with_version(body), cfg)
        except (requests.RequestException, ValueError, KeyError) as error:
            return lines + [f"GRC did not answer ({type(error).__name__}). Nothing is lost, send again later."]
        lines.append(f"{report['incident_id']}: {result}")
    return lines
