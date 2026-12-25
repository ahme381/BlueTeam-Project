#!/usr/bin/env python3
"""CNC 411 lab - ordinary office activity. Run on the Kali VM only.

Usage: sudo python3 normal.py            40 minutes to learn from, then 20 minutes to test on
       sudo python3 normal.py 40 20 101  the same, with the first run number written out

Four pretend workstations, each with its own address and network card, log in,
mistype a password now and then, look up names and do some administration.
The first part teaches the model. The second part is recorded as BENIGN runs, to
measure false alarms. It contains one honest cron change by an administrator,
chosen before testing, because our rule is expected to flag it.
"""
import os
import pwd
import random
import re
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

DC01, LINUX01 = "192.168.88.10", "192.168.88.20"          # hard-coded: the only machines contacted
STATIONS = {                                              # address: (account, machine it works on)
    "192.168.88.51": ("omar.adel", DC01),
    "192.168.88.52": ("mona.samir", DC01),
    "192.168.88.53": ("omar.adel", DC01),
    "192.168.88.54": ("webadmin", LINUX01),
}
NAMES = ["dc01.lab.local", "_ldap._tcp.lab.local", "lab.local", "mail.lab.local", "intranet.lab.local",
         "www.example.com", "docs.example.com", "www.example.org", "time.example.net"]
PERIOD = 10 * 60                                          # one BENIGN run is ten minutes long


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def run(command, **options):
    try:
        return subprocess.run(command, capture_output=True, text=True, timeout=60, **options)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(command, 1, "", "timeout")


class Station:
    """One pretend employee computer: a network namespace with its own card."""

    def __init__(self, number, address, card, person, home, secrets):
        self.space, self.address = f"ws{number}", address
        self.account, self.target = STATIONS[address]
        self.card, self.person, self.home, self.secrets = card, person, home, secrets
        self.random = random.Random(number)               # same choices every time
        self.done, self.problems = 0, 0

    def connect(self):
        link = f"mv{self.space}"
        for command in (["netns", "add", self.space],
                        ["link", "add", link, "link", self.card, "address",      # same card every time, or arpwatch complains
                         f"02:00:00:00:00:{self.address.split('.')[-1]}", "type", "macvlan", "mode", "bridge"],
                        ["link", "set", link, "netns", self.space],
                        ["-n", self.space, "addr", "add", f"{self.address}/24", "dev", link],
                        ["-n", self.space, "link", "set", "lo", "up"],
                        ["-n", self.space, "link", "set", link, "up"]):
            subprocess.run(["ip", *command], check=True)

    def inside(self, command, **options):
        return run(["ip", "netns", "exec", self.space, "sudo", "-H", "-u", self.person, "--", *command], **options)

    def windows_login(self, password):
        reply = self.inside(["nxc", "smb", DC01, "-d", "lab.local", "-u", self.account, "-p", password])
        return "[+]" in reply.stdout

    def linux_login(self, password, command="uptime", stdin=""):
        helper = self.home / "lab-runs" / "ask.sh"
        return self.inside(
            ["env", f"LAB_WORD={password}", f"SSH_ASKPASS={helper}", "SSH_ASKPASS_REQUIRE=force", "ssh",
             "-o", "StrictHostKeyChecking=accept-new", "-o", "PubkeyAuthentication=no",
             "-o", "NumberOfPasswordPrompts=1", "-o", "ConnectTimeout=10",
             f"{self.account}@{LINUX01}", command], input=stdin).returncode == 0

    def as_root(self, command):
        word = self.secrets["linux"]
        return self.linux_login(word, f"sudo -S -p '' {command}", word + "\n")

    def log_in(self):
        """Usually right the first time. Sometimes one or two typing mistakes come first."""
        login = self.windows_login if self.target == DC01 else self.linux_login
        word = self.secrets["windows" if self.target == DC01 else "linux"]
        for _ in range(self.random.choices([0, 1, 2], [85, 11, 4])[0]):
            login(word[:-1] + self.random.choice("xyz"))
            time.sleep(self.random.uniform(2, 5))
        return login(word)

    def look_up(self):
        for name in self.random.sample(NAMES, self.random.randint(2, 6)):
            self.inside(["dig", "+tries=1", "+time=1", f"@{DC01}", name])
        return True

    def administer(self):
        return self.as_root("id") if self.target == LINUX01 else self.look_up()

    def work(self, until):
        while time.time() < until:
            task = self.random.choices([self.log_in, self.look_up, self.administer], [5, 4, 1])[0]
            self.done += 1
            self.problems += not task()
            time.sleep(min(self.random.uniform(30, 90), max(0, until - time.time())))


def everyone_works(stations, minutes, label):
    until = time.time() + minutes * 60
    threads = [threading.Thread(target=s.work, args=(until,), daemon=True) for s in stations]
    for thread in threads:
        thread.start()
    while any(t.is_alive() for t in threads):
        time.sleep(60)
        print(f"{label}: {max(0, round((until - time.time()) / 60))} minutes left, "
              f"{sum(s.done for s in stations)} tasks, {sum(s.problems for s in stations)} problems", flush=True)


def read_secrets(home):
    """The fake lab passwords are read from the attack scripts, so they are not written twice."""
    spray, linux = (home / "spray.sh").read_text(), (home / "linux.sh").read_text()
    return {"windows": re.search(r"^PASSWORD='([^']+)'", spray, re.M).group(1),
            "linux": re.search(r'(\S+) > "\$WORK/words"', linux).group(1)}


def clean_up():
    for number in range(1, len(STATIONS) + 1):
        subprocess.run(["ip", "netns", "del", f"ws{number}"], capture_output=True)


def main():
    learn, test, first = (int(v) for v in (sys.argv[1:] + ["40", "20", "101"][len(sys.argv) - 1:]))
    person = os.environ.get("SUDO_USER", "")
    if os.geteuid() != 0 or not person or person == "root":
        raise SystemExit("Run it as: sudo python3 normal.py")
    route = run(["ip", "-4", "route", "get", DC01]).stdout
    if " via " in route or " dev " not in route:
        raise SystemExit("DC01 is not on this VM's local lab network. Stopping.")
    card, home = re.search(r" dev (\S+)", route).group(1), Path(pwd.getpwnam(person).pw_dir)
    secrets, out = read_secrets(home), home / "lab-runs"
    out.mkdir(exist_ok=True)
    helper = out / "ask.sh"
    helper.write_text('#!/bin/sh\nprintf "%s\\n" "$LAB_WORD"\n')
    helper.chmod(0o755)

    clean_up()
    stations = [Station(n, a, card, person, home, secrets) for n, a in enumerate(STATIONS, 1)]
    try:
        for s in stations:
            s.connect()
        time.sleep(3)
        for s in stations:                                # stop now, not after an hour, if something is wrong
            if not s.log_in():
                raise SystemExit(f"{s.address} could not log in as {s.account}. Nothing was recorded.")
            print(f"{s.address} works as {s.account}", flush=True)

        start = now()
        everyone_works(stations, learn, "Learning part")
        (out / "baseline_period.txt").write_text(f"{start} {now()}\n")
        print(f"BASELINE {start} {now()}", flush=True)

        truth, number = out / "ground_truth.csv", first
        for part in range(max(1, test * 60 // PERIOD)):
            time.sleep(90)                                # keeps neighbouring runs apart
            start = now()
            if part == 0:
                stations[3].as_root("sh -c 'echo \"# nightly backup, planned\" > /etc/cron.d/lab-backup'")
            everyone_works(stations, PERIOD / 60, f"Test part {part + 1}")
            with truth.open("a") as file:
                for s in stations:
                    file.write(f"RUN-2026-{number:03d},BENIGN,{s.address},{s.target},{start},{now()}\n")
                    number += 1
        print("NORMAL-DONE. Copy these lines:")
        print("".join(line + "\n" for line in truth.read_text().splitlines() if ",BENIGN," in line))
    finally:
        clean_up()


if __name__ == "__main__":
    main()
