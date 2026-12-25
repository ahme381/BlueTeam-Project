"""Disables or enables a lab account on DC01. The only code that changes a real machine.

Three limits, so one mistake is not enough to lock the wrong account:
1. config.yaml lists accounts that are never touched.
2. The script searches only inside the LabUsers folder.
3. On DC01 the response account has no rights outside that folder.
"""
import json
import re
import subprocess
from pathlib import Path

SCRIPT = Path(__file__).with_name("ad_account.ps1")


class ResponseError(Exception):
    """The action was not carried out. The text is shown to the analyst."""


def call(job):
    """Runs the PowerShell script and returns its JSON answer."""
    try:
        reply = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(SCRIPT)],
            input=json.dumps(job), capture_output=True, text=True, timeout=30)
        return json.loads(reply.stdout)
    except subprocess.TimeoutExpired:
        raise ResponseError("DC01 did not answer in 30 seconds.") from None
    except (OSError, ValueError):
        raise ResponseError("The account script did not run.") from None


def set_account(name, enable, cfg, password):
    """Returns a sentence for the action log, or raises ResponseError."""
    settings = cfg["response"]["active_directory"]
    if not re.fullmatch(r"[a-z0-9._-]{1,20}", name):
        raise ResponseError("This is not a valid account name.")
    if name in settings["never_touch"]:
        raise ResponseError(f"{name} is on the never-touch list.")
    if not password:
        raise ResponseError("The password of the response account is missing.")
    answer = call({"server": settings["server"], "ou": settings["allowed_ou"], "user": settings["user"],
                   "password": password, "account": name, "enable": enable})
    if not answer.get("ok"):
        raise ResponseError(f"DC01 refused: {answer.get('error', 'unknown error')}")
    state = "enabled" if enable else "disabled"
    return f"{name} is {state} on DC01." if answer.get("changed") else f"{name} was already {state} on DC01."
