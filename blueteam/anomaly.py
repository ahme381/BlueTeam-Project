"""Machine learning: learns what normal activity looks like and flags what does not fit.

The model is nearest neighbours: a time window is unusual when even the closest
normal windows are far from it. Isolation Forest was tried first and dropped,
because it cannot tell how far a value lies outside the range it was trained on.

It never sees attack labels or exercise IDs. Its incidents are for a person to
review and never trigger an action.
"""
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd
from sklearn.neighbors import NearestNeighbors

from .detector import build, group_by

FEATURES = {
    "events": "events",
    "failed_logins": "failed logins",
    "successful_logins": "successful logins",
    "distinct_users": "different accounts",
    "distinct_hosts": "different machines",
    "weak_tickets": "weakly encrypted service tickets",
    "ids_alerts": "network alerts",
    "dns_queries": "DNS queries",
    "max_rule_level": "highest Wazuh level",
}


def features(group):
    logins = [e for e in group if e.action == "login"]
    return {
        "events": len(group),
        "failed_logins": sum(e.outcome == "failure" for e in logins),
        "successful_logins": sum(e.outcome == "success" for e in logins),
        "distinct_users": len({e.user for e in logins if e.user}),
        "distinct_hosts": len({e.host for e in group}),
        "weak_tickets": sum(e.action == "service_ticket" and e.detail["encryption"] in ("0x17", "0x18")
                            for e in group),
        "ids_alerts": sum(e.action == "ids_alert" for e in group),
        "dns_queries": sum(e.action == "dns_query" for e in group),
        "max_rule_level": max(e.rule_level for e in group),
    }


def split_windows(events, minutes):
    """One group per source (address, or machine if there is none) and time window."""
    seconds = minutes * 60
    return group_by(events, lambda e: (e.src_ip or e.host, int(e.time.timestamp()) // seconds * seconds))


def save_baseline(events, cfg, path):
    """Stores the feature rows of attack-free activity. Returns how many windows it has."""
    rows = [features(g) for g in split_windows(events, cfg["anomaly"]["window_minutes"]).values()]
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(rows, columns=list(FEATURES)).to_csv(path, index=False)
    return len(rows)


def detect_anomalies(events, rule_incidents, cfg, baseline_path):
    """Returns (incidents, message about the model state)."""
    settings = cfg["anomaly"]
    if not Path(baseline_path).exists():
        return [], "Model off: no baseline of normal activity yet."
    train = pd.read_csv(baseline_path)[list(FEATURES)]
    if len(train) < settings["min_training_windows"]:
        return [], (f"Model off: the baseline has {len(train)} windows, "
                    f"it needs {settings['min_training_windows']}.")

    middle = train.median()
    spread = (1.4826 * (train - middle).abs().median()).clip(lower=1)      # robust standard deviation
    neighbours = settings["neighbours"]
    model = NearestNeighbors(n_neighbors=neighbours).fit((train / spread).to_numpy())
    # Without an argument, kneighbors() leaves each training window out of its own neighbours.
    usual = pd.Series(model.kneighbors()[0].mean(axis=1))
    limit = max(float(usual.quantile(settings["training_quantile"])), settings["min_deviation"])

    covered = {event_id for i in rule_incidents for event_id in i.event_ids}
    incidents = []
    for (source, start), group in split_windows(events, settings["window_minutes"]).items():
        if any(e.event_id in covered for e in group):
            continue                                    # a rule already explains this window
        row = pd.DataFrame([features(group)])[list(FEATURES)]
        distance = float(model.kneighbors((row / spread).to_numpy())[0].mean())
        # The reason: how far each number is from its usual value.
        gaps = ((row.iloc[0] - middle).abs() / spread).sort_values(ascending=False)
        if distance <= limit:
            continue
        top = [name for name in gaps.index[:3] if gaps[name] > 0]
        begin = datetime.fromtimestamp(start, timezone.utc)
        reasons = [f"{FEATURES[n].capitalize()}: {row.iloc[0][n]:g}, normally about {middle[n]:g}." for n in top]
        src_ip = group[0].src_ip
        incidents.append(build(
            "ANOMALY", "Unusual activity", "medium", group, reasons,
            {"distance_from_normal": round(distance, 2), "limit": round(limit, 2),
             "window_start": begin.isoformat(), "source": source},
            [f"ip:{src_ip}"] if src_ip else [], src_ip=src_ip,
            users={e.user for e in group if e.user}, detector="ml"))
    return incidents, f"Model on: trained on {len(train)} windows of normal activity."
