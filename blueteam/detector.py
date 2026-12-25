"""Detection rules. Each rule returns Incidents that carry their own evidence."""
import hashlib
from collections import Counter, defaultdict
from datetime import timedelta

from .models import Incident


def make_id(prefix, *parts):
    """Same input, same ID. Running the pipeline twice never duplicates incidents."""
    return prefix + "-" + hashlib.sha256("|".join(map(str, parts)).encode()).hexdigest()[:10]


def group_by(events, key):
    groups = defaultdict(list)
    for event in events:
        groups[key(event)].append(event)
    return groups


def find_bursts(events, minutes, is_attack):
    """Slides a time window over sorted events. Overlapping matches become one burst."""
    window, start, found = timedelta(minutes=minutes), 0, []
    for end in range(len(events)):
        while events[end].time - events[start].time > window:
            start += 1
        if is_attack(events[start:end + 1]):
            if found and start <= found[-1][1]:
                found[-1][1] = end
            else:
                found.append([start, end])
    return [events[a:b + 1] for a, b in found]


def build(technique, name, severity, events, reasons, facts, links, host="", src_ip="",
          users=(), compromised=(), detector="rule"):
    events = sorted(events, key=lambda e: e.time)
    return Incident(
        incident_id=make_id("INC", technique, host, src_ip, events[0].event_id),
        technique=technique, name=name, severity=severity, detector=detector,
        host=host or events[0].host, src_ip=src_ip, start=events[0].time, end=events[-1].time,
        users=sorted(set(users)), compromised_users=sorted(set(compromised)), facts=facts, reasons=reasons,
        event_ids=[e.event_id for e in events], links=links, synthetic=any(e.synthetic for e in events))


def is_person(user):
    return bool(user) and not user.endswith("$")      # names ending in $ are computers


def password_spray(events, cfg):
    """One address, many accounts, few tries on each (T1110.003)."""
    rule, incidents = cfg["rules"]["password_spray"], []
    logins = [e for e in events if e.action == "login" and e.src_ip and is_person(e.user)]
    for src_ip, group in group_by(logins, lambda e: e.src_ip).items():
        failures = [e for e in group if e.outcome == "failure"]

        def is_attack(burst):
            users = {e.user for e in burst}
            return len(users) >= rule["min_users"] and len(burst) <= rule["max_tries_per_user"] * len(users)

        for burst in find_bursts(failures, rule["window_minutes"], is_attack):
            until = burst[-1].time + timedelta(minutes=rule["window_minutes"])
            wins = [e for e in group if e.outcome == "success" and burst[0].time <= e.time <= until]
            # An account opened during the attack from the same address is treated as stolen.
            stolen, users = {e.user for e in wins}, {e.user for e in burst}
            seconds = int((burst[-1].time - burst[0].time).total_seconds())
            reasons = [f"{src_ip} failed to log in to {len(users)} different accounts in {seconds or 'under 1'} seconds "
                       f"(limit: {rule['min_users']} accounts in {rule['window_minutes']} minutes)."]
            if stolen:
                reasons.append(f"The same address then logged in as: {', '.join(sorted(stolen))}.")
            incidents.append(build(
                "T1110.003", "Password spraying", "critical" if stolen else "high", burst + wins, reasons,
                {"failed_logins": len(burst), "accounts_tried": len(users | stolen),
                 "accounts_opened": len(stolen), "duration_seconds": seconds},
                [f"ip:{src_ip}"] + [f"user:{u}" for u in stolen],
                src_ip=src_ip, users=users | stolen, compromised=stolen))
    return incidents


def password_guessing(events, cfg):
    """One address, one account, many tries (T1110.001)."""
    rule, incidents = cfg["rules"]["password_guessing"], []
    logins = [e for e in events if e.action == "login" and e.src_ip and is_person(e.user)]
    for (src_ip, host, user), group in group_by(logins, lambda e: (e.src_ip, e.host, e.user)).items():
        failures = [e for e in group if e.outcome == "failure"]
        for burst in find_bursts(failures, rule["window_minutes"], lambda b: len(b) >= rule["min_failures"]):
            until = burst[-1].time + timedelta(minutes=rule["window_minutes"])
            wins = [e for e in group if e.outcome == "success" and burst[0].time <= e.time <= until]
            reasons = [f"{src_ip} failed {len(burst)} times to log in as {user} on {host} "
                       f"(limit: {rule['min_failures']} in {rule['window_minutes']} minutes)."]
            links = [f"ip:{src_ip}"]
            if wins:
                reasons.append(f"The next login as {user} from the same address succeeded.")
                links += [f"user:{user}", f"access:{host}"]
            incidents.append(build(
                "T1110.001", "Password guessing", "critical" if wins else "high", burst + wins, reasons,
                {"failed_logins": len(burst), "accounts_tried": 1, "accounts_opened": int(bool(wins))},
                links, host=host, src_ip=src_ip, users=[user], compromised=[user] if wins else []))
    return incidents


def kerberoasting(events, cfg):
    """A weakly encrypted ticket for a service account can be cracked offline (T1558.003)."""
    weak, incidents = cfg["rules"]["kerberoasting"]["weak_encryption"], []
    tickets = [e for e in events if e.action == "service_ticket" and is_person(e.user)
               and e.detail["encryption"] in weak and is_person(e.detail["service"])
               and e.detail["service"].lower() != "krbtgt"]
    for (user, src_ip), group in group_by(tickets, lambda e: (e.user, e.src_ip)).items():
        services = sorted({e.detail["service"] for e in group})
        incidents.append(build(
            "T1558.003", "Kerberoasting", "high", group,
            [f"{user} asked for a ticket for service account {', '.join(services)} using old RC4 encryption "
             f"({group[0].detail['encryption']}), which can be cracked offline."],
            {"tickets": len(group), "service_accounts": services, "encryption": group[0].detail["encryption"]},
            [f"user:{user}"] + ([f"ip:{src_ip}"] if src_ip else []),
            src_ip=src_ip, users=[user], compromised=[user]))
    return incidents


def after_linux_compromise(events, cfg, guesses):
    """sudo and cron changes are normal. After a stolen login they are the next attack step."""
    limit, incidents = timedelta(minutes=cfg["rules"]["after_compromise_minutes"]), []
    stolen = [i for i in guesses if i.compromised_users]

    for entry in stolen:
        user = entry.compromised_users[0]
        sudo = [e for e in events if e.action == "privilege_use" and e.host == entry.host and e.user == user
                and entry.start <= e.time <= entry.end + limit]
        if sudo:
            incidents.append(build(
                "T1548.003", "Privilege escalation with sudo", "critical", sudo,
                [f"{user} ran commands as root on {entry.host} after that account was stolen."],
                {"root_commands": len(sudo), "first_command": sudo[0].detail["command"]},
                [f"access:{entry.host}", f"user:{user}"], host=entry.host, users=[user], compromised=[user]))

    changes = [e for e in events if e.action == "schedule_change"]
    for host, on_host in group_by(changes, lambda e: e.host).items():
        for group in find_bursts(on_host, 10, lambda b: True):
            related = [i for i in stolen if i.host == host and i.start <= group[0].time <= i.end + limit]
            paths = sorted({e.detail["path"] for e in group})
            reasons = [f"A logged-in person changed scheduled tasks on {host}: {', '.join(paths)}."]
            if related:
                reasons.append(f"This happened after the account {related[0].compromised_users[0]} was stolen.")
            incidents.append(build(
                "T1053.003", "Scheduled task change (cron)", "critical" if related else "medium", group, reasons,
                {"changes": len(group), "paths": paths, "after_stolen_login": bool(related)},
                [f"access:{host}"], host=host))
    return incidents


def arp_poisoning(events, cfg):
    """An address suddenly belongs to another network card (T1557.002)."""
    # Which address does each card normally use? Learned from arpwatch and from network traffic.
    seen = defaultdict(Counter)
    for e in events:
        if e.action == "arp_seen":
            seen[e.detail["mac"]][e.detail["ip"]] += 1
        elif e.action in ("dns_query", "ids_alert") and e.detail.get("mac") and e.src_ip:
            seen[e.detail["mac"]][e.src_ip] += 1
    owners = {mac: addresses.most_common(1)[0][0] for mac, addresses in seen.items()}
    fixed, incidents = cfg["network"]["protected_ips"], []
    changes = [e for e in events if e.action == "arp_change"]
    for (host, ip), group in group_by(changes, lambda e: (e.host, e.detail["ip"])).items():
        is_gateway = ip == cfg["network"]["gateway"]
        if not is_gateway and ip not in fixed and len(group) < 2:
            continue                                   # one change can be a replaced network card
        role = " (the gateway)" if is_gateway else " (a protected server)" if ip in fixed else ""
        macs = {e.detail["mac"] for e in group} | {e.detail["old_mac"] for e in group}
        # The attacker is the other known machine that uses one of these cards.
        suspects = sorted({owners[m] for m in macs if m in owners and owners[m] != ip})
        attacker = suspects[0] if len(suspects) == 1 else ""
        reasons = [f"The address {ip}{role} moved between network cards "
                   f"{', '.join(sorted(m for m in macs if m))}."]
        if attacker:
            reasons.append(f"One of these cards belongs to {attacker}.")
        incident = build(
            "T1557.002", "ARP poisoning", "high", group, reasons,
            {"changes": len(group), "address": ip, "is_gateway": is_gateway},
            [f"ip:{attacker}"] if attacker else [], host=host)
        # Set after the ID is made: the attacker is often identified later, by the next traffic.
        incident.src_ip = attacker
        incidents.append(incident)
    return incidents


def dns_tunneling(events, cfg):
    """Data hidden inside many long, different DNS names (T1071.004)."""
    rule, incidents = cfg["rules"]["dns_tunneling"], []

    def domain(event):
        return ".".join(event.detail["query"].lower().rstrip(".").split(".")[-2:])

    def is_attack(burst):
        names = [e.detail["query"] for e in burst]
        return (len(names) >= rule["min_queries"]
                and sum(map(len, names)) / len(names) >= rule["min_name_length"]
                and len(set(names)) / len(names) >= rule["min_unique_ratio"])

    queries = [e for e in events if e.action == "dns_query" and e.detail["query"]]
    for (source, name), group in group_by(queries, lambda e: (e.src_ip or e.host, domain(e))).items():
        for burst in find_bursts(group, rule["window_minutes"], is_attack):
            length = round(sum(len(e.detail["query"]) for e in burst) / len(burst))
            incidents.append(build(
                "T1071.004", "DNS tunneling", "high", burst,
                [f"{source} sent {len(burst)} DNS queries under {name}, average length {length} characters "
                 f"(limits: {rule['min_queries']} queries, {rule['min_name_length']} characters)."],
                {"queries": len(burst), "domain": name, "average_length": length},
                [f"ip:{burst[0].src_ip}"] if burst[0].src_ip else [], src_ip=burst[0].src_ip))
    return incidents


def join_cases(incidents, minutes=120):
    """Steps that share an address or a stolen account belong to one attack story."""
    cases = []
    for incident in sorted(incidents, key=lambda i: (i.start, i.incident_id)):
        links = set(incident.links)
        match = next((c for c in cases if c["links"] & links
                      and incident.start - c["end"] <= timedelta(minutes=minutes)), None)
        if match is None:
            match = {"id": make_id("CASE", incident.incident_id), "links": set(), "end": incident.end}
            cases.append(match)
        match["links"] |= links
        match["end"] = max(match["end"], incident.end)
        incident.case_id = match["id"]
    return incidents


def detect(events, cfg):
    guesses = password_guessing(events, cfg)
    return join_cases(password_spray(events, cfg) + guesses + kerberoasting(events, cfg)
                      + after_linux_compromise(events, cfg, guesses)
                      + arp_poisoning(events, cfg) + dns_tunneling(events, cfg))
