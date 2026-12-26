"""Command line. Run "python -m blueteam --help" to see the commands."""
import argparse
import json
import time
from datetime import datetime, timezone

import requests

from .anomaly import detect_anomalies, save_baseline
from .collector import WazuhReader, read_file, write_file
from .detector import detect, join_cases
from .evaluate import evaluate, save_results, sensitivity
from .integration import grc_report, load_assets, load_runs, send_all
from .models import ROOT, load_config
from .normalizer import normalize_all
from .store import Store


def analyse(events, cfg):
    """Rules first, then the model on what the rules did not explain."""
    incidents = detect(events, cfg)
    unusual, note = detect_anomalies(events, incidents, cfg, ROOT / cfg["paths"]["baseline"])
    return join_cases(incidents + unusual), note


def process(alerts, cfg, store, live):
    events, skipped = normalize_all(alerts)
    incidents, note = analyse(events, cfg)
    assets, problem = load_assets(cfg)
    if problem:
        print(problem)
    for incident in incidents:
        store.save(incident, assets.get(incident.host.lower(), {}), cfg, live)
    print(f"{len(alerts)} alerts, {len(events)} events, {skipped} skipped, {len(incidents)} incidents. {note}")
    return events, incidents


def load(path):
    alerts, broken = read_file(path)
    if broken:
        print(f"Warning: {broken} broken lines in {path}")
    return alerts


def main():
    parser = argparse.ArgumentParser(prog="blueteam")
    commands = parser.add_subparsers(dest="command", required=True)
    replay = commands.add_parser("replay", help="analyse a saved alert file")
    replay.add_argument("file")
    live = commands.add_parser("live", help="watch Wazuh and analyse new alerts")
    live.add_argument("--every", type=int, default=15, help="seconds between checks")
    export = commands.add_parser("export", help="save Wazuh alerts to a file")
    export.add_argument("since", help="for example 2026-12-26T18:00:00Z")
    export.add_argument("until")
    export.add_argument("file")
    baseline = commands.add_parser("baseline", help="teach the model from attack-free alerts")
    baseline.add_argument("file")
    score = commands.add_parser("evaluate", help="compare detections with the ground truth")
    score.add_argument("file")
    score.add_argument("truth")
    report = commands.add_parser("report", help="build the GRC reports")
    report.add_argument("--truth", help="ground truth file, to add the exercise run ID")
    report.add_argument("--send", action="store_true", help="post them to the GRC API")
    commands.add_parser("new-session", help="put the current incidents aside and start with an empty dashboard")
    args = parser.parse_args()

    cfg = load_config()
    if args.command == "replay":
        process(load(args.file), cfg, Store(ROOT / cfg["paths"]["database"]), live=False)
    elif args.command == "live":
        reader, store = WazuhReader(cfg), Store(ROOT / cfg["paths"]["database"])
        since = datetime.now(timezone.utc).isoformat(timespec="seconds")
        print(f"Watching Wazuh from {since}. Press Ctrl+C to stop.")
        try:
            while True:
                try:
                    process(reader.fetch(since), cfg, store, live=True)
                    store.end_old_blocks(cfg)
                except requests.RequestException as error:
                    print(f"Wazuh did not answer ({type(error).__name__}), trying again.")
                time.sleep(args.every)
        except KeyboardInterrupt:
            print("Stopped.")
    elif args.command == "export":
        alerts = WazuhReader(cfg).fetch(args.since, args.until)
        write_file(alerts, args.file)
        print(f"Saved {len(alerts)} alerts to {args.file}")
    elif args.command == "baseline":
        events, _ = normalize_all(load(args.file))
        count = save_baseline(events, cfg, ROOT / cfg["paths"]["baseline"])
        print(f"Baseline saved: {count} windows. Needed: {cfg['anomaly']['min_training_windows']}.")
    elif args.command == "evaluate":
        events, _ = normalize_all(load(args.file))
        incidents, note = analyse(events, cfg)
        runs, assets = load_runs(args.truth), load_assets(cfg)[0]
        result = evaluate([i.to_dict() for i in incidents], runs, assets)
        result["synthetic"] = any(e.synthetic for e in events)
        table = sensitivity(events, runs, assets, cfg)
        save_results(result, table, ROOT / "data/out")
        print(note)
        print(json.dumps({k: v for k, v in result.items() if k != "pairs"}, indent=2))
        for row in table:
            print(row)
    elif args.command == "new-session":
        database = ROOT / cfg["paths"]["database"]
        active = {a["target"] for a in Store(database).actions() if a["status"] == "done"}
        if active:
            raise SystemExit(f"Still disabled or isolated: {', '.join(sorted(active))}. Press Undo in the dashboard first.")
        kept = database.with_name(f"session-{datetime.now():%Y%m%d-%H%M%S}.db")
        database.rename(kept)
        print(f"Old incidents kept in {kept}. Restart live detection now.")
    elif args.command == "report":
        store = Store(ROOT / cfg["paths"]["database"])
        runs = load_runs(args.truth) if args.truth else []
        reports = [grc_report(i, store.actions(i["incident_id"]), runs) for i in store.incidents()]
        out = ROOT / "data/out/grc_reports.json"
        out.write_text(json.dumps(reports, indent=2), encoding="utf-8")
        print(f"Saved {len(reports)} reports to {out}")
        if args.send:
            print(*send_all(reports, store, cfg), sep="\n")


if __name__ == "__main__":
    main()
