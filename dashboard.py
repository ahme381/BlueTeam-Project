"""Analyst dashboard. Start it with: python -m streamlit run dashboard.py"""
import json
from statistics import median

import pandas as pd
import streamlit as st

from blueteam.active_directory import ResponseError
from blueteam.explainer import llm_summary, plain_explanation
from blueteam.integration import grc_report, load_assets, load_runs, seconds_between, send_report
from blueteam.models import ROOT, load_config
from blueteam.opnsense import blocked
from blueteam.responder import NEEDS_APPROVAL, NEEDS_PASSWORD, is_live
from blueteam.store import Store

st.set_page_config(page_title="Blue Team", page_icon=":material/shield:", layout="wide")
cfg = load_config()
store = Store(ROOT / cfg["paths"]["database"])
STATUS = {"pending": "Waiting for approval", "simulated": "Simulated", "done": "Done", "rejected": "Rejected",
          "undone": "Undone",
          "refused": "Refused by policy", "failed": "Failed", "running": "Running", "approved": "Approved"}
STATUS_COLOR = {"pending": "orange", "done": "green", "undone": "blue", "failed": "red", "refused": "red"}
SEVERITY_COLOR = {"critical": "red", "high": "orange", "medium": "yellow"}


def in_words(seconds):
    if seconds is None:
        return "not measured"
    return f"{seconds:.1f} s" if seconds < 120 else f"{seconds / 60:.0f} min"


@st.cache_data(ttl=15, show_spinner=False)
def firewall_state():
    """What the firewall itself says, not what our database believes."""
    if not is_live("block_ip", cfg):
        return "Firewall: simulated", "gray"
    try:
        now_blocked = blocked(cfg["response"]["opnsense"])
    except ResponseError:
        return "Firewall: no answer", "red"
    return ("Blocked now: " + ", ".join(sorted(now_blocked)), "red") if now_blocked else ("Firewall: nobody blocked", "green")


def show_state():
    baseline = ROOT / cfg["paths"]["baseline"]
    windows = len(pd.read_csv(baseline)) if baseline.exists() else 0
    ready = windows >= cfg["anomaly"]["min_training_windows"]
    with st.container(horizontal=True):
        text, color = firewall_state()
        st.badge(text, icon=":material/security:", color=color)
        st.badge(f"ML model: trained on {windows} normal windows" if ready else "ML model: off",
                 icon=":material/network_intelligence:", color="green" if ready else "gray")
        st.badge("People approve account and isolation actions", icon=":material/how_to_reg:", color="blue")


def show_timeline(incident):
    """When it began, when we saw it, and when the first real action was finished."""
    acted = [a for a in store.actions(incident["incident_id"]) if a["status"] in ("done", "undone") and a["finished_at"]]
    first = min(acted, key=lambda a: a["finished_at"], default=None)
    began, seen, contained = st.columns(3)
    began.metric("Attack began (UTC)", f"{pd.Timestamp(incident['start']):%H:%M:%S}", border=True)
    seen.metric("Detected after", in_words(seconds_between(incident["start"], incident["detected_at"])), border=True)
    if first:
        who = "automatically" if first["decided_by"] is None else f"approved by {first['decided_by']}"
        contained.metric("Contained after detection",
                         in_words(seconds_between(incident["detected_at"], first["finished_at"])),
                         help=f"First real action: {first['kind']} on {first['target']}, {who}.", border=True)
    else:
        contained.metric("Contained after detection", "no real action", border=True)


def show_actions(incident, asked):
    """asked: actions already shown in this case, so the same question appears only once."""
    actions = store.actions(incident["incident_id"])
    if not actions:
        st.write("No automatic action. An analyst should review this.")
    for action in actions:
        text, yes, no = st.columns([6, 1, 1], vertical_alignment="center")
        status = action["status"]
        name = (f":{STATUS_COLOR.get(status, 'gray')}-badge[{STATUS[status]}] "
                f"**{action['kind']}** on `{action['target']}`")
        repeated = (action["kind"], action["target"]) in asked
        asked.add((action["kind"], action["target"]))
        if repeated:
            text.markdown(f"{name}. Same action as above, one decision covers both.")
            continue
        text.markdown(f"{name}. {action['note']}")
        needs_password = action["kind"] in NEEDS_PASSWORD and is_live(action["kind"], cfg) and not password
        if status == "pending" or (status == "failed" and NEEDS_APPROVAL[action["kind"]]):
            for column, label, approve in ((yes, "Approve", True), (no, "Reject", False)):
                if column.button(label, key=f"{label}-{action['action_id']}",
                                 disabled=not person.strip() or (approve and needs_password),
                                 type="primary" if approve else "secondary"):
                    if not store.decide(action["action_id"], approve, person, cfg, password):
                        st.toast("Someone already decided on this action.")
                    st.rerun()
        elif status == "done":
            if yes.button("Undo", key=f"undo-{action['action_id']}", disabled=not person.strip() or needs_password):
                try:
                    store.undo(action["action_id"], person, cfg, password)
                except ResponseError as error:
                    st.error(str(error))
                else:
                    st.rerun()


def show_incident(incident, asked):
    asset = incident["asset"]
    st.subheader(incident["name"])
    with st.container(horizontal=True):
        st.badge(incident["severity"].upper(), color=SEVERITY_COLOR[incident["severity"]])
        st.badge(f"MITRE {incident['technique']}", color="violet")
        st.badge(f"{incident['host']}, criticality tier {asset.get('criticality_tier', '?')}", color="blue")
        st.badge("Found by a rule" if incident["detector"] == "rule" else "Found by the ML model", color="gray")
    st.caption(f"{pd.Timestamp(incident['start']):%Y-%m-%d} | {incident['incident_id']}")
    show_timeline(incident)
    st.markdown("**Why it was flagged**")
    st.write(plain_explanation(incident))
    if incident["llm_text"]:
        st.info(incident["llm_text"])
    if incident["llm_note"]:
        st.caption(incident["llm_note"])
    if st.button("Write AI summary", key=f"llm-{incident['incident_id']}"):
        with st.spinner("The local model is writing, this takes several seconds"):
            text, note = llm_summary(incident, cfg)
            store.run("UPDATE incidents SET llm_text=?, llm_note=? WHERE incident_id=?",
                      (text, note, incident["incident_id"]))
        st.rerun()
    st.markdown("**Response**")
    show_actions(incident, asked)
    with st.expander(f"Evidence: {len(incident['event_ids'])} log events"):
        st.json(incident["facts"])
        st.code("\n".join(incident["event_ids"]), language=None)


st.html("<style>.stMainBlockContainer {padding-top: 2.5rem}</style>")
st.title("Blue Team")
st.caption("Detects attacks on Windows, Linux and the network, explains them, and responds.")
person = st.sidebar.text_input("Your name", help="Recorded with every approval or rejection.")
if not person.strip():
    st.sidebar.caption("Enter your name to approve or reject actions.")
password, live_actions = "", cfg["response"]["live_actions"]
if live_actions:
    password = st.sidebar.text_input("Response account password", type="password", autocomplete="off",
                                     help=f"For {cfg['response']['active_directory']['user']}. Kept in memory only.")
    st.sidebar.warning(f"Real: {', '.join(live_actions)}. Everything else is simulated.")
else:
    st.sidebar.warning("All actions are simulated. Nothing is changed.")


@st.fragment(run_every="5s")
def page():
    """Everything below the title. It reloads itself, so new attacks appear without a click."""
    incidents = store.incidents()
    if any(i["synthetic"] for i in incidents):
        st.warning("Some of these incidents come from synthetic test data. They are not lab results.")
    cases, case_of = {}, {}
    for item in incidents:
        cases.setdefault(item["case_id"], []).append(item)
        case_of[item["incident_id"]] = item["case_id"]
    pending = {(case_of[a["incident_id"]], a["kind"], a["target"])
               for a in store.actions() if a["status"] == "pending"}

    seen = [s for i in incidents if (s := seconds_between(i["start"], i["detected_at"])) is not None]
    found_at = {i["incident_id"]: i["detected_at"] for i in incidents}
    stopped = [s for a in store.actions() if a["kind"] == "block_ip" and a["status"] in ("done", "undone")
               and (s := seconds_between(found_at[a["incident_id"]], a["finished_at"])) is not None]
    show_state()
    for column, label, value in zip(st.columns(5), ("Attack cases", "Critical incidents", "Waiting for approval",
                                                    "Typical detection time", "Automatic block time"),
                                    (len(cases), sum(i["severity"] == "critical" for i in incidents), len(pending),
                                     in_words(median(seen) if seen else None),
                                     in_words(median(stopped) if stopped else None))):
        column.metric(label, value, border=True)

    attacks, exchange, results, history = st.tabs(["Attacks", "Assets and GRC", "Evaluation", "History"])
    with attacks:
        if not cases:
            st.write("No attacks detected.")
        newest_first = sorted(cases.items(), key=lambda c: c[1][0]["start"], reverse=True)
        for number, (case_id, steps) in enumerate(newest_first):
            with st.expander(" > ".join(s["name"] for s in steps) + f"  ({case_id})", expanded=number == 0):
                asked = set()
                for step in steps:
                    with st.container(border=True):
                        show_incident(step, asked)
    with exchange:
        show_exchange(incidents)
    with results:
        show_evaluation()
    with history:
        st.dataframe(pd.DataFrame(store.rows("SELECT time, actor, what FROM audit ORDER BY id DESC LIMIT 500")),
                     hide_index=True, width="stretch")


def show_exchange(incidents):
    """What we receive from GRC and the Red team, and what GRC gets back."""
    try:
        assets = load_assets(cfg)
    except (OSError, ValueError) as error:              # includes a GRC server that does not answer
        st.error(f"The asset profiles could not be read ({type(error).__name__}).")
        return
    st.markdown("**From GRC: which machines matter most**")
    table = pd.DataFrame(assets.values())
    table["applicable_standards"] = table["applicable_standards"].map(", ".join)
    st.dataframe(table, hide_index=True, width="stretch")

    runs_file = ROOT / cfg["integration"]["runs_file"]
    runs = load_runs(runs_file) if runs_file.exists() else []
    reports = [grc_report(i, store.actions(i["incident_id"]), runs) for i in incidents]
    st.markdown("**To GRC: one report for each incident**")
    if not reports:
        st.write("No incidents to report.")
        return
    st.dataframe(pd.DataFrame(reports), hide_index=True, width="stretch")
    save, send, _ = st.columns([1, 1, 3])
    save.download_button("Download JSON", json.dumps(reports, indent=2), "grc_reports.json", "application/json")
    if send.button("Send to GRC", disabled=not cfg["integration"]["grc_url"],
                   help="Needs integration.grc_url in config.yaml, or the GRC_URL variable."):
        try:
            st.toast(f"GRC accepted {len([send_report(r, cfg) for r in reports])} reports.")
        except (OSError, ValueError) as error:
            st.error(f"GRC did not accept the reports ({type(error).__name__}).")
    with st.expander("Newest report as JSON"):
        st.json(reports[-1])


def show_evaluation():
    file = ROOT / "data/out/evaluation.json"
    if not file.exists():
        st.write("No evaluation yet. Run the evaluate command, see README.md.")
        return
    result = json.loads(file.read_text(encoding="utf-8"))
    if result["synthetic"]:
        st.error("Synthetic test data. These numbers must not be used in the report.")
    for column, name in zip(st.columns(4), ("precision", "recall", "f1", "accuracy")):
        value = result[name]
        column.metric(name.capitalize(), "n/a" if value is None else f"{value:.0%}")
    st.caption(f"{result['runs']} runs: {result['tp']} caught, {result['fn']} missed, "
               f"{result['fp']} false alarms, {result['tn']} correctly quiet.")
    left, right = st.columns(2)
    left.image(str(ROOT / "data/out/confusion_matrix.png"))
    right.write("Password spraying: effect of the account limit")
    right.dataframe(pd.DataFrame(result["sensitivity"]), hide_index=True)


page()
