"""Turns Wazuh alerts from different products into one Event format.

The detector only sees Events, so it does not care whether a login came from
Windows or Linux, or whether a block came from FortiGate or OPNsense.
"""
import ipaddress
import re
from datetime import datetime, timezone

from .models import Event

CRON_PATHS = ("/etc/crontab", "/etc/cron.d", "/var/spool/cron")
MAX_DELAY_SECONDS = 600


def get(data, path, default=""):
    """get(alert, "data.win.system.eventID") without crashing on missing keys."""
    for key in path.split("."):
        if not isinstance(data, dict) or key not in data:
            return default
        data = data[key]
    return default if data is None else data


def clean_ip(value):
    """Valid address, or "" for empty, broken and loopback values."""
    try:
        ip = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return ""
    ip = getattr(ip, "ipv4_mapped", None) or ip      # ::ffff:192.168.88.5
    return "" if ip.is_loopback or ip.is_unspecified else str(ip)


def clean_user(value):
    """LAB\\Omar.Adel and omar.adel@LAB.LOCAL both become omar.adel."""
    user = str(value or "").strip().split("\\")[-1].split("@")[0].lower()
    return "" if user in ("-", "anonymous logon") else user


def clean_mac(value):
    """arpwatch writes 0:c:29:1:2:3 and Suricata writes 00:0c:29:01:02:03."""
    parts = str(value or "").lower().split(":")
    return ":".join(p.zfill(2) for p in parts) if len(parts) == 6 else ""


def parse_time(value):
    time = datetime.fromisoformat(value)
    if time.tzinfo is None:
        raise ValueError("timestamp has no timezone")
    return time.astimezone(timezone.utc)


def event_time(alert):
    """When it happened. Agents send in batches, so arrival can be 20 seconds late.

    The Windows time is used only if it is close to the arrival time, so a wrong
    clock on one machine cannot move its events far away from the others.
    """
    arrived = parse_time(alert["timestamp"])
    found = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{1,6})\d*Z$", str(get(alert, "data.win.system.systemTime")))
    if not found:
        return arrived
    happened = parse_time(found.group(1).ljust(26, "0") + "+00:00")
    return happened if abs((arrived - happened).total_seconds()) <= MAX_DELAY_SECONDS else arrived

def from_windows(alert):
    event_id = str(get(alert, "data.win.system.eventID"))
    info = get(alert, "data.win.eventdata", {})
    user, ip = clean_user(info.get("targetUserName")), clean_ip(info.get("ipAddress"))

    if event_id in ("4624", "4625", "4771"):
        return dict(action="login", outcome="success" if event_id == "4624" else "failure",
                    user=user, src_ip=ip, detail={"windows_event": event_id})
    if event_id == "4769":
        return dict(action="service_ticket", outcome="success", user=user, src_ip=ip,
                    detail={"service": str(info.get("serviceName", "")),
                            "encryption": str(info.get("ticketEncryptionType", "")).lower()})
    if event_id in ("4720", "4725"):
        return dict(action="account_change", user=user, detail={"windows_event": event_id})
    if "Sysmon" in str(get(alert, "data.win.system.channel")):
        if event_id == "22":
            return dict(action="dns_query", detail={"query": str(info.get("queryName", ""))})
        if event_id == "1":
            return dict(action="process_start", user=clean_user(info.get("user")),
                        detail={"command": str(info.get("commandLine", ""))})
    if event_id == "4688":
        return dict(action="process_start", user=clean_user(info.get("subjectUserName")),
                    detail={"command": str(info.get("newProcessName", ""))})
    return dict(action="other", user=user, src_ip=ip, detail={"windows_event": event_id})


def from_linux(alert):
    groups, data = get(alert, "rule.groups", []), get(alert, "data", {})
    program = get(alert, "predecoder.program_name")

    # PAM repeats what sshd already said, so counting it would double the logins.
    # The decoder is checked too: a login after many failures becomes Wazuh rule 40112,
    # which has neither the sshd group nor the authentication_success group.
    log = str(get(alert, "full_log"))
    is_ssh = get(alert, "decoder.name") == "sshd" or ("sshd" in groups and "pam" not in groups)
    if is_ssh and "more authentication failure" not in log:       # that line only sums up earlier ones
        failed = {"authentication_failed", "authentication_failures", "invalid_login"} & set(groups)
        if failed or "authentication_success" in groups or ": Accepted " in log:
            return dict(action="login", outcome="failure" if failed else "success",
                        user=clean_user(data.get("dstuser") or data.get("srcuser")),
                        src_ip=clean_ip(data.get("srcip")))
    if "sudo" in groups and data.get("command"):
        return dict(action="privilege_use", outcome="success", user=clean_user(data.get("srcuser")),
                    detail={"run_as": str(data.get("dstuser", "")), "command": str(data["command"])})
    if "audit" in data:
        audit = data["audit"]
        path = str(get(audit, "file.name") or get(audit, "directory.name"))
        # auid is the person who logged in. It stays the same after sudo.
        human = str(audit.get("auid", "")).isdigit() and 1000 <= int(audit["auid"]) < 4294967295
        if audit.get("key") == "audit-wazuh-w" and path.startswith(CRON_PATHS) and human:
            return dict(action="schedule_change", outcome="success",
                        detail={"path": path, "auid": str(audit["auid"]), "program": str(audit.get("exe", ""))})
        return dict(action="process_start", detail={"command": str(audit.get("exe", ""))})
    if program == "arpwatch" or "arpwatch" in groups:
        text = get(alert, "full_log")
        found = re.search(r"(flip flop|changed ethernet address|new station) (\S+) (\S+)(?: \((\S+?)\))?", text)
        if found:
            kind, ip, mac, old_mac = found.groups()
            return dict(action="arp_seen" if kind == "new station" else "arp_change",
                        detail={"ip": clean_ip(ip), "mac": clean_mac(mac), "old_mac": clean_mac(old_mac)})
    return dict(action="other", src_ip=clean_ip(data.get("srcip")))


def from_suricata(alert):
    data = get(alert, "data", {})
    base = dict(src_ip=clean_ip(data.get("src_ip")), dst_ip=clean_ip(data.get("dest_ip")))
    mac = clean_mac(get(data, "ether.src_mac") or (get(data, "ether.src_macs", []) or [""])[0])
    if data.get("event_type") == "dns" and get(data, "dns.type") in ("answer", "response"):
        return dict(action="other", **base)                        # count each question once
    if data.get("event_type") == "dns":
        query = get(data, "dns.rrname") or get((get(data, "dns.query", []) or [{}])[0], "rrname")
        return dict(action="dns_query", detail={"query": str(query), "mac": mac}, **base)
    return dict(action="ids_alert", detail={"signature": str(get(data, "alert.signature")), "mac": mac}, **base)


def from_firewall(alert):
    data = get(alert, "data", {})
    word = str(data.get("action", "")).lower()
    blocked = word in ("deny", "denied", "block", "blocked", "drop", "dropped")
    return dict(action="firewall", outcome="blocked" if blocked else "allowed",
                src_ip=clean_ip(data.get("srcip")), dst_ip=clean_ip(data.get("dstip")))


def normalize(alert):
    """One Wazuh alert in, one Event out. Raises ValueError if it has no usable time."""
    decoder = str(get(alert, "decoder.name")).lower()
    groups = get(alert, "rule.groups", [])
    if "win" in get(alert, "data", {}):
        vendor, fields = "windows", from_windows(alert)
    elif "suricata" in groups or get(alert, "data.event_type") in ("alert", "dns"):
        vendor, fields = "suricata", from_suricata(alert)
    elif decoder.startswith("fortigate"):
        vendor, fields = "fortinet", from_firewall(alert)
    elif decoder in ("pf", "opnsense", "filterlog"):
        vendor, fields = "opnsense", from_firewall(alert)
    else:
        vendor, fields = "linux", from_linux(alert)

    if not get(alert, "timestamp") or not get(alert, "id"):
        raise ValueError("alert has no timestamp or id")
    return Event(event_id=str(alert["id"]), time=event_time(alert), vendor=vendor,
                 host=get(alert, "agent.name", "unknown"), rule_level=int(get(alert, "rule.level", 0)),
                 rule_text=str(get(alert, "rule.description")),
                 synthetic=alert.get("synthetic") is True, **fields)


def normalize_all(alerts):
    """Returns (events sorted by time without duplicates, number of alerts skipped)."""
    events, skipped = {}, 0
    for alert in alerts:
        try:
            event = normalize(alert)
            events[event.event_id] = event
        except (ValueError, TypeError, AttributeError):
            skipped += 1
    return sorted(events.values(), key=lambda e: (e.time, e.event_id)), skipped
