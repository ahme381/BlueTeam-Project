"""SQLite storage for incidents, actions and the audit trail."""
import json
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .responder import execute, propose, undo

SCHEMA = """
CREATE TABLE IF NOT EXISTS incidents (
    incident_id TEXT PRIMARY KEY, data TEXT NOT NULL, asset TEXT NOT NULL,
    detected_at TEXT, llm_text TEXT DEFAULT '', llm_note TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS actions (
    action_id TEXT PRIMARY KEY, incident_id TEXT NOT NULL, kind TEXT NOT NULL, target TEXT NOT NULL,
    status TEXT NOT NULL, note TEXT DEFAULT '', decided_by TEXT, decided_at TEXT, finished_at TEXT);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT, time TEXT NOT NULL, actor TEXT NOT NULL, what TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sent (incident_id TEXT PRIMARY KEY, body TEXT NOT NULL, version INTEGER, time TEXT);
"""


def now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def simulated(cfg):
    """The same settings, with every action only simulated."""
    return {**cfg, "response": {**cfg["response"], "live_actions": []}}


class Store:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self.connect()) as db, db:
            db.executescript(SCHEMA)

    def connect(self):
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        return db

    def run(self, sql, values=()):
        """Runs one change and returns how many rows it touched."""
        with closing(self.connect()) as db, db:
            return db.execute(sql, values).rowcount

    def rows(self, sql, values=()):
        with closing(self.connect()) as db:
            return [dict(row) for row in db.execute(sql, values)]

    def log(self, actor, what):
        self.run("INSERT INTO audit (time, actor, what) VALUES (?, ?, ?)", (now(), actor, what))

    def save(self, incident, asset, cfg, live):
        """Adds or updates an incident. detected_at is set once, and only for live detection:
        a replay of old logs has no real detection time, so its MTTD must stay empty."""
        added = self.run("INSERT OR IGNORE INTO incidents (incident_id, data, asset, detected_at) VALUES (?,?,?,?)",
                         (incident.incident_id, json.dumps(incident.to_dict()), json.dumps(asset),
                          now() if live else None))
        if added:
            self.log("system", f"Detected {incident.name} ({incident.incident_id}).")
        else:
            self.run("UPDATE incidents SET data=?, asset=? WHERE incident_id=?",
                     (json.dumps(incident.to_dict()), json.dumps(asset), incident.incident_id))
        for action in propose(incident, cfg):
            new = self.run("INSERT OR IGNORE INTO actions (action_id, incident_id, kind, target, status, note) "
                           "VALUES (:action_id, :incident_id, :kind, :target, :status, :note)", action)
            if new and action["status"] == "pending":
                self.copy_earlier_result(action["action_id"])
            elif new and action["status"] == "approved":
                self.copy_earlier_result(action["action_id"])
                # Nobody approves these, so old logs must never cause a real one.
                self.finish(action["action_id"], "policy", cfg if live else simulated(cfg))

    def same_actions(self, action_id):
        """The same action on the same target, asked for by other steps of the same attack case."""
        return self.rows("""
            SELECT other.* FROM actions this
            JOIN incidents mine ON mine.incident_id = this.incident_id
            JOIN actions other ON other.kind = this.kind AND other.target = this.target
                              AND other.action_id != this.action_id
            JOIN incidents theirs ON theirs.incident_id = other.incident_id
            WHERE this.action_id = ?
              AND json_extract(mine.data, '$.case_id') = json_extract(theirs.data, '$.case_id')""", (action_id,))

    def copy_earlier_result(self, action_id):
        """An account that this case already disabled does not need a second approval."""
        for other in self.same_actions(action_id):
            if other["status"] in ("done", "simulated"):
                self.run("UPDATE actions SET status=?, note=?, decided_by=?, decided_at=?, finished_at=? "
                         "WHERE action_id=?", (other["status"], other["note"], other["decided_by"],
                                               other["decided_at"], now(), action_id))
                return

    def decide(self, action_id, approve, person, cfg, password=""):
        """A person approves or rejects. Returns False if someone already decided.
        One decision covers the same action in the whole case. A failed action can be tried again."""
        person = person.strip()
        if not person:
            raise ValueError("The name of the person deciding is required.")
        status = "approved" if approve else "rejected"
        changed = self.run("UPDATE actions SET status=?, decided_by=?, decided_at=? "
                           "WHERE action_id=? AND status IN ('pending', 'failed')", (status, person, now(), action_id))
        if not changed:
            return False
        self.log(person, f"{status.capitalize()} action {action_id}.")
        if approve:
            self.finish(action_id, person, cfg, password)
        result = self.rows("SELECT * FROM actions WHERE action_id=?", (action_id,))[0]
        for other in self.same_actions(action_id):
            self.run("UPDATE actions SET status=?, note=?, decided_by=?, decided_at=?, finished_at=? "
                     "WHERE action_id=? AND status IN ('pending', 'failed')",
                     (result["status"], result["note"], person, result["decided_at"], result["finished_at"],
                      other["action_id"]))
        return True

    def undo(self, action_id, person, cfg, password=""):
        """Reverses a finished action. Raises ResponseError, and changes nothing here, if that fails."""
        action = self.rows("SELECT * FROM actions WHERE action_id=?", (action_id,))[0]
        if action["status"] != "done" or not person.strip():
            raise ValueError("Only a finished action can be undone, by a named person.")
        note = undo(action, cfg, password)
        for item in [action] + self.same_actions(action_id):
            self.run("UPDATE actions SET status='undone', note=? WHERE action_id=? AND status='done'",
                     (note, item["action_id"]))
        self.log(person.strip(), f"Undid {action['kind']} on {action['target']}. {note}")

    def end_old_blocks(self, cfg):
        """Blocks are temporary. Called by live detection, removes those that are older than the limit."""
        limit = datetime.now(timezone.utc) - timedelta(minutes=cfg["response"]["block_minutes"])
        for action in self.rows("SELECT * FROM actions WHERE kind='block_ip' AND status='done'"):
            current = self.rows("SELECT status FROM actions WHERE action_id=?", (action["action_id"],))[0]
            if current["status"] == "done" and datetime.fromisoformat(action["finished_at"]) < limit:
                try:
                    self.undo(action["action_id"], "policy", cfg)
                except Exception as error:                       # tried again at the next check
                    self.log("policy", f"Could not end the block on {action['target']}. {error}")

    def finish(self, action_id, actor, cfg, password=""):
        """Runs an approved action exactly once."""
        if not self.run("UPDATE actions SET status='running' WHERE action_id=? AND status='approved'", (action_id,)):
            return
        action = self.rows("SELECT * FROM actions WHERE action_id=?", (action_id,))[0]
        try:
            status, note = execute(action, cfg, password)
        except Exception as error:                      # a failed action must be visible, never silent
            status, note = "failed", str(error)
        self.run("UPDATE actions SET status=?, note=?, finished_at=? WHERE action_id=?",
                 (status, note, now(), action_id))
        self.log(actor, f"{action['kind']} on {action['target']}: {status}. {note}")

    def with_version(self, body):
        """Adds the version and time that GRC needs. They change only when the content changes.
        The version is a clock value, so it keeps rising after new-session starts an empty database."""
        text, time = json.dumps(body, sort_keys=True), now().replace("+00:00", "Z")
        old = next(iter(self.rows("SELECT * FROM sent WHERE incident_id=?", (body["incident_id"],))), None)
        if old and old["body"] == text:
            return {**body, "version": old["version"], "timestamp": old["time"]}
        version = max(int(datetime.now(timezone.utc).timestamp()), old["version"] + 1 if old else 0)
        self.run("INSERT OR REPLACE INTO sent VALUES (?, ?, ?, ?)", (body["incident_id"], text, version, time))
        return {**body, "version": version, "timestamp": time}

    def incidents(self):
        result = []
        for row in self.rows("SELECT * FROM incidents"):
            item = json.loads(row["data"])
            item.update(asset=json.loads(row["asset"]), detected_at=row["detected_at"],
                        llm_text=row["llm_text"], llm_note=row["llm_note"])
            result.append(item)
        return sorted(result, key=lambda i: i["start"])

    def actions(self, incident_id=None):
        if incident_id:
            return self.rows("SELECT * FROM actions WHERE incident_id=? ORDER BY kind, target", (incident_id,))
        return self.rows("SELECT * FROM actions ORDER BY incident_id, kind, target")
