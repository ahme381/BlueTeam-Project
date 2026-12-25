"""Blocks an address on the OPNsense firewall, or allows it again, through its REST API.

The firewall has one rule that drops everything from the address list BLOCKED_IPS.
This file only adds addresses to that list and removes them. It cannot change rules.
"""
import ipaddress
import re
from pathlib import Path

import requests
from requests.adapters import HTTPAdapter

from .active_directory import ResponseError


class PinnedCertificate(HTTPAdapter):
    """The firewall made its own certificate, so exactly that one is accepted and no other."""

    def __init__(self, fingerprint):
        self.fingerprint = fingerprint
        super().__init__()

    def init_poolmanager(self, *args, **kwargs):
        super().init_poolmanager(*args, assert_fingerprint=self.fingerprint, assert_hostname=False, **kwargs)

    def cert_verify(self, conn, url, verify, cert):
        conn.cert_reqs = "CERT_NONE"               # the fingerprint replaces the check of the issuer


def read_key(path):
    """OPNsense gives the key as a small file with the lines key=... and secret=..."""
    try:
        text = Path(path).expanduser().read_text(encoding="utf-8")
    except OSError:
        raise ResponseError("The OPNsense API key file is missing.") from None
    found = dict(re.findall(r"^(key|secret)=(\S+)", text, re.M))
    if len(found) != 2:
        raise ResponseError("The OPNsense API key file is not complete.")
    return found["key"], found["secret"]


def call(path, settings, data=None):
    """One API request. Sends data as POST, or reads with GET when there is none."""
    if not settings["fingerprint"]:
        raise ResponseError("Set response.opnsense.fingerprint in config.yaml first.")
    try:
        with requests.Session() as session:
            session.trust_env = False
            session.mount("https://", PinnedCertificate(settings["fingerprint"]))
            reply = session.request("GET" if data is None else "POST", f"{settings['url']}/api/{path}",
                                    json=data, auth=read_key(settings["key_file"]), timeout=10)
            if reply.status_code in (401, 403):
                raise ResponseError("OPNsense refused: the API key is wrong or has no permission for this.")
            reply.raise_for_status()
            return reply.json()
    except (requests.RequestException, ValueError) as error:
        raise ResponseError(f"OPNsense did not accept the request ({type(error).__name__}).") from None


def blocked(settings):
    """The addresses that the firewall is dropping right now."""
    return {row["ip"] for row in call(f"firewall/alias_util/list/{settings['alias']}", settings)["rows"]}


def set_block(address, block, cfg):
    """Returns a sentence for the action log, or raises ResponseError."""
    settings = cfg["response"]["opnsense"]
    ip = ipaddress.ip_address(address)
    if address in cfg["network"]["protected_ips"]:
        raise ResponseError(f"{address} belongs to a protected machine.")
    if not any(ip in ipaddress.ip_network(n) for n in settings["lab_networks"]):
        raise ResponseError(f"{address} is outside the lab networks.")
    call(f"firewall/alias_util/{'add' if block else 'delete'}/{settings['alias']}", settings, {"address": address})
    if (address in blocked(settings)) != block:                    # read it back, never assume
        raise ResponseError(f"OPNsense answered, but the list does not show the change for {address}.")
    if not block:
        return f"{address} is allowed through the firewall again."
    # Connections that were already open would survive the new rule, so they are closed too.
    call("diagnostics/firewall/kill_states", settings, {"filter": address})
    return f"{address} is blocked on the firewall for {cfg['response']['block_minutes']} minutes."
