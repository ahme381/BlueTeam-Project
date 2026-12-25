"""Isolates a Linux machine from the network, or connects it again, over SSH.

The SSH key can only start one script on that machine, with one of three words:
isolate, release or status. It cannot open a shell. Isolation keeps two paths
open: logs to Wazuh, and SSH from this computer so that it can be undone.
"""
import subprocess
from pathlib import Path

from .active_directory import ResponseError

EXPECTED = {"isolate": "isolated", "release": "open", "status": None}


def call(address, word, settings):
    """Runs one word on the machine and returns its answer."""
    try:
        reply = subprocess.run(
            ["ssh", "-i", str(Path(settings["key_file"]).expanduser()), "-o", "BatchMode=yes",
             "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=10",
             f"{settings['user']}@{address}", word],
            capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        raise ResponseError(f"{address} did not answer in 30 seconds.") from None
    except OSError:
        raise ResponseError("The ssh program did not start.") from None
    if reply.returncode != 0:
        lines = reply.stderr.strip().splitlines()
        raise ResponseError(f"{address} refused: {lines[-1] if lines else 'unknown error'}")
    return reply.stdout.strip()


def set_isolation(host, isolate, cfg):
    """Returns a sentence for the action log, or raises ResponseError."""
    settings = cfg["response"]["linux"]
    address = settings["hosts"].get(host.lower())
    if not address:
        raise ResponseError(f"{host} is not on the list of machines that may be isolated.")
    word = "isolate" if isolate else "release"
    answer = call(address, word, settings)
    if answer != EXPECTED[word]:
        raise ResponseError(f"{host} answered '{answer}' instead of '{EXPECTED[word]}'.")
    return f"{host} is cut off from the network, except Wazuh." if isolate else f"{host} is connected again."
