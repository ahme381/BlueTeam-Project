"""Reads Wazuh alerts, from a saved file or from the live Wazuh indexer."""
import getpass
import json
import os
from pathlib import Path

import requests

from .models import ROOT


def read_file(path):
    """One JSON alert per line. Broken lines are counted, not hidden."""
    alerts, broken = [], 0
    with open(path, encoding="utf-8") as lines:
        for line in lines:
            if not line.strip():
                continue
            try:
                alerts.append(json.loads(line))
            except json.JSONDecodeError:
                broken += 1
    return alerts, broken


def write_file(alerts, path):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as out:
        for alert in alerts:
            out.write(json.dumps(alert, ensure_ascii=False) + "\n")


class WazuhReader:
    """Reads alerts through the SSH tunnel. The password is asked for and never saved."""

    def __init__(self, cfg):
        self.cfg = cfg["wazuh"]
        self.session = requests.Session()
        user = os.environ.get("WAZUH_USER") or input("Wazuh user: ")
        self.session.auth = (user, os.environ.get("WAZUH_PASSWORD") or getpass.getpass("Wazuh password: "))
        ca_file = ROOT / self.cfg["ca_file"]
        if not ca_file.exists():
            raise SystemExit(f"Missing certificate {ca_file}. See 'Connect to Wazuh' in README.md.")
        self.session.verify = str(ca_file)

    def fetch(self, since, until="now", page=1000):
        """All alerts between two times, oldest first, page by page."""
        alerts, after = [], None
        while True:
            body = {"size": page, "sort": [{"timestamp": "asc"}, {"id": "asc"}],
                    "query": {"range": {"timestamp": {"gte": since, "lte": until}}}}
            if after:
                body["search_after"] = after
            reply = self.session.post(f"{self.cfg['url']}/{self.cfg['index']}/_search", json=body, timeout=30)
            reply.raise_for_status()
            hits = reply.json()["hits"]["hits"]
            alerts += [hit["_source"] for hit in hits]
            if len(hits) < page:
                return alerts
            after = hits[-1]["sort"]
