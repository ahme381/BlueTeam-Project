"""Builds SYNTHETIC alerts shaped like Wazuh's, to test the code. Never report these as results.

    python tests/make_samples.py
"""
import csv
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

FOLDER = Path(__file__).resolve().parent.parent / "data" / "samples"
START = datetime(2026, 1, 1, 8, 0, tzinfo=timezone.utc)
KALI, GATEWAY = "192.168.88.128", "192.168.88.2"
USERS = [f"user{n:02d}" for n in range(1, 21)]


class Samples:
    def __init__(self):
        self.alerts, self.runs = [], []

    def add(self, seconds, host, groups, data, level=3, text="", decoder="", program="", log=""):
        self.alerts.append({
            "synthetic": True, "id": f"SYN-{len(self.alerts):05d}",
            "timestamp": (START + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%S.000+0000"),
            "agent": {"name": host}, "decoder": {"name": decoder}, "predecoder": {"program_name": program},
            "rule": {"groups": groups, "level": level, "description": text}, "data": data, "full_log": log})

    def run(self, technique, start, end, target="DC01", source=KALI):
        def text(seconds):
            return (START + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.runs.append([f"RUN-0000-{len(self.runs) + 1:03d}", technique, source, target, text(start), text(end)])

    def windows(self, seconds, event_id, **info):
        self.add(seconds, "DC01", ["windows"], {"win": {
            "system": {"eventID": event_id, "channel": "Security"}, "eventdata": info}})

    def windows_login(self, seconds, user, ip, ok):
        self.windows(seconds, "4624" if ok else "4625", targetUserName=user, ipAddress=ip)

    def ssh_login(self, seconds, user, ip, ok):
        self.add(seconds, "linux01", ["syslog", "sshd", "authentication_success" if ok else "authentication_failed"],
                 {"srcip": ip, "dstuser": user}, program="sshd")

    def sudo(self, seconds, user, command):
        self.add(seconds, "linux01", ["syslog", "sudo"],
                 {"srcuser": user, "dstuser": "root", "command": command}, program="sudo")

    def cron(self, seconds, auid):
        self.add(seconds, "linux01", ["audit"], {"audit": {
            "key": "audit-wazuh-w", "auid": auid, "exe": "/usr/bin/tee", "file": {"name": "/etc/cron.d/job"}}})

    def arp(self, seconds, log):
        self.add(seconds, "linux01", ["syslog", "arpwatch"], {}, program="arpwatch", log=log)

    def dns(self, seconds, ip, name):
        self.add(seconds, "linux01", ["ids", "suricata"],
                 {"event_type": "dns", "src_ip": ip, "dest_ip": GATEWAY, "dns": {"rrname": name}})


def normal_day(s, start, windows):
    """Ordinary logins with a few typing mistakes, one window after another."""
    for w in range(windows):
        for n in range(3 + w % 3):
            user, ip = USERS[(w + n) % 20], f"192.168.88.{50 + (w + n) % 20}"
            if (w + n) % 4 == 0:
                s.windows_login(start + w * 300 + n * 20, user, ip, ok=False)
            s.windows_login(start + w * 300 + n * 20 + 5, user, ip, ok=True)


def baseline():
    s = Samples()
    normal_day(s, 0, 24)
    return s


def scenarios():
    s = Samples()
    normal_day(s, 0, 4)
    s.run("BENIGN", 0, 1199, source="192.168.88.52")

    # 1. Windows: spraying, then Kerberoasting with a stolen account
    for n, user in enumerate(USERS):
        s.windows_login(2000 + n, user, KALI, ok=user in ("user10", "user17"))
    s.run("T1110.003", 2000, 2019)
    s.windows(2200, "4769", targetUserName="user10@LAB.LOCAL", serviceName="svc_sql",
              ticketEncryptionType="0x17", ipAddress=f"::ffff:{KALI}")
    s.run("T1558.003", 2200, 2201)

    # 2. Linux: guessing, sudo, cron
    for n in range(10):
        s.ssh_login(12000 + n, "webadmin", KALI, ok=n == 9)
    s.run("T1110.001", 12000, 12009, "LINUX01")
    s.sudo(12100, "webadmin", "/usr/bin/id")
    s.run("T1548.003", 12100, 12101, "LINUX01")
    s.cron(12200, "1001")
    s.run("T1053.003", 12200, 12201, "LINUX01")

    # 3. Network: ARP poisoning, DNS tunneling
    s.arp(22000, f"arpwatch: new station {KALI} 0:c:29:aa:aa:aa")
    s.arp(22050, f"arpwatch: flip flop {GATEWAY} 0:c:29:aa:aa:aa (0:50:56:bb:bb:bb)")
    s.run("T1557.002", 22000, 22051, "LINUX01")
    for n in range(40):
        s.dns(22300 + n, KALI, f"{n:04d}{'abcdef0123456789' * 2}.t.lab.test")
    s.run("T1071.004", 22300, 22340, "LINUX01")

    # 4. A slow spray, made to slip under the rule limit
    for n in range(12):
        s.windows_login(40000 + n * 100, USERS[n], "192.168.88.129", ok=False)
    s.run("T1110.003", 40000, 41100, source="192.168.88.129")

    # 5. Normal administration that looks suspicious
    s.sudo(50000, "ahmed", "/usr/bin/apt update")
    s.cron(50010, "1000")
    s.run("BENIGN", 50000, 50010, "LINUX01", source="192.168.88.1")
    for n in range(3):
        s.dns(52000 + n, "192.168.88.50", "www.example.com")
    s.run("BENIGN", 52000, 52003, "LINUX01", source="192.168.88.50")
    return s


def write(samples, name):
    FOLDER.mkdir(parents=True, exist_ok=True)
    with open(FOLDER / f"{name}.jsonl", "w", encoding="utf-8", newline="\n") as out:
        out.writelines(json.dumps(a) + "\n" for a in samples.alerts)
    if samples.runs:
        with open(FOLDER / f"{name}_truth.csv", "w", encoding="utf-8", newline="") as out:
            writer = csv.writer(out)
            writer.writerow(["exercise_run_id", "mitre_technique_id", "source_ip", "target", "start_utc", "end_utc"])
            writer.writerows(samples.runs)


if __name__ == "__main__":
    write(baseline(), "synthetic_baseline")
    write(scenarios(), "synthetic_attacks")
    print(f"Written to {FOLDER}")
