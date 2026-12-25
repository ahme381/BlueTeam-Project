"""Compares detections with the ground truth written on the attacker machine.

The unit is one exercise run: an attack step, or a period of normal activity
marked BENIGN. Each run has one true label and one predicted label.
"""
import copy
import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

from .detector import detect
from .integration import find_run

SEVERITY = {"critical": 0, "high": 1, "medium": 2}


def predict(run, found):
    """found: the incidents that belong to this run."""
    if not found:
        return "BENIGN"
    names = [i["technique"] for i in sorted(found, key=lambda i: SEVERITY[i["severity"]])]
    return run["mitre_technique_id"] if run["mitre_technique_id"] in names else names[0]


def ratio(top, bottom):
    return round(top / bottom, 3) if bottom else None       # None = cannot be calculated


def evaluate(incidents, runs, assets):
    # Every incident counts for one run only, so a caught step cannot hide a missed one next to it.
    owned, unlabelled = {}, []
    for incident in incidents:
        run = find_run(incident, runs, assets.get(incident["host"].lower(), {}).get("ip_or_url", ""))
        if run:
            owned.setdefault(run["exercise_run_id"], []).append(incident)
        else:
            unlabelled.append(incident["incident_id"])
    pairs = [(run["mitre_technique_id"], predict(run, owned.get(run["exercise_run_id"], []))) for run in runs]
    tp = sum(true != "BENIGN" and guess != "BENIGN" for true, guess in pairs)
    fn = sum(true != "BENIGN" and guess == "BENIGN" for true, guess in pairs)
    fp = sum(true == "BENIGN" and guess != "BENIGN" for true, guess in pairs)
    tn = sum(true == "BENIGN" and guess == "BENIGN" for true, guess in pairs)
    return {
        "synthetic": any(i["synthetic"] for i in incidents),
        "runs": len(pairs), "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": ratio(tp, tp + fp), "recall": ratio(tp, tp + fn),
        "f1": ratio(2 * tp, 2 * tp + fp + fn), "accuracy": ratio(tp + tn, len(pairs)),
        "correct_technique": ratio(sum(t == g for t, g in pairs if t != "BENIGN"), tp + fn),
        "incidents_outside_runs": unlabelled, "pairs": pairs,
    }


def sensitivity(events, runs, assets, cfg, limits=(3, 5, 8, 12, 16, 20)):
    """Password spraying at different limits: a lower limit catches more and raises more false alarms."""
    table = []
    for limit in limits:
        changed = copy.deepcopy(cfg)
        changed["rules"]["password_spray"]["min_users"] = limit
        incidents = [i.to_dict() for i in detect(events, changed) if i.technique == "T1110.003"]
        chosen = [r for r in runs if r["mitre_technique_id"] in ("T1110.003", "BENIGN")]
        result = evaluate(incidents, chosen, assets)
        table.append({"min_users": limit, "recall": result["recall"],
                      "false_alarm_rate": ratio(result["fp"], result["fp"] + result["tn"])})
    return table


def save_results(result, table, folder):
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "evaluation.json").write_text(json.dumps({**result, "sensitivity": table}, indent=2), encoding="utf-8")

    labels = sorted({label for pair in result["pairs"] for label in pair})
    grid = [[sum(p == (true, guess) for p in result["pairs"]) for guess in labels] for true in labels]
    figure, axis = plt.subplots(figsize=(7, 6))
    axis.imshow(grid, cmap="Blues")
    axis.set_xticks(range(len(labels)), labels, rotation=45, ha="right")
    axis.set_yticks(range(len(labels)), labels)
    axis.set_xlabel("Detected as")
    axis.set_ylabel("What really happened")
    highest = max(max(row) for row in grid)
    for y, row in enumerate(grid):
        for x, count in enumerate(row):
            axis.text(x, y, count, ha="center", va="center", color="white" if count > highest / 2 else "black")
    axis.set_title("SYNTHETIC TEST DATA, NOT A RESULT" if result["synthetic"] else "Confusion matrix, lab runs")
    figure.tight_layout()
    figure.savefig(folder / "confusion_matrix.png", dpi=150)
    plt.close(figure)
