"""Chooses a response and decides whether a person must approve it first."""
from .active_directory import ResponseError, set_account
from .detector import make_id
from .linux_host import set_isolation
from .opnsense import set_block

NEEDS_APPROVAL = {"block_ip": False, "disable_account": True, "isolate_host": True}
NEEDS_PASSWORD = {"disable_account"}      # isolating uses an SSH key instead


def propose(incident, cfg):
    """List of actions for one incident. The policy is fixed here, the LLM has no part in it."""
    technique, stolen = incident.technique, incident.compromised_users
    wanted = []
    if technique in ("T1110.003", "T1110.001", "T1557.002", "T1071.004") and incident.src_ip:
        wanted.append(("block_ip", incident.src_ip))
    if technique in ("T1110.003", "T1558.003"):
        wanted += [("disable_account", user) for user in stolen]
    if technique in ("T1548.003", "T1053.003") and incident.severity == "critical":
        wanted.append(("isolate_host", incident.host))

    actions = []
    for kind, target in wanted:
        status, note = ("pending" if NEEDS_APPROVAL[kind] else "approved"), ""
        if kind == "block_ip" and target in cfg["network"]["protected_ips"]:
            status, note = "refused", "This address belongs to a protected machine."
        elif kind == "block_ip":
            note = f"Temporary, {cfg['response']['block_minutes']} minutes."
        actions.append({"action_id": make_id("ACT", incident.incident_id, kind, target),
                        "incident_id": incident.incident_id, "kind": kind, "target": target,
                        "status": status, "note": note})
    return actions


def is_live(kind, cfg):
    return kind in cfg["response"]["live_actions"]


def execute(action, cfg, password=""):
    """Carries out an approved action, or only says what it would do if that kind is not live."""
    kind, target = action["kind"], action["target"]
    if not is_live(kind, cfg):
        return "simulated", f"Simulated: {kind} on {target}. Nothing was changed."
    if kind == "disable_account":
        return "done", set_account(target, False, cfg, password)
    if kind == "isolate_host":
        return "done", set_isolation(target, True, cfg)
    if kind == "block_ip":
        return "done", set_block(target, True, cfg)
    raise ResponseError(f"No live connection for {kind} yet.")


def undo(action, cfg, password=""):
    """Reverses a real action, for a false alarm or after the user is safe again."""
    if action["kind"] == "disable_account":
        return set_account(action["target"], True, cfg, password)
    if action["kind"] == "isolate_host":
        return set_isolation(action["target"], False, cfg)
    if action["kind"] == "block_ip":
        return set_block(action["target"], False, cfg)
    raise ResponseError(f"{action['kind']} cannot be undone here.")
