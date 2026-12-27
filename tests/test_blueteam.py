"""Run with: python -m pytest"""
import copy
import csv

import pytest
import requests
from fastapi.testclient import TestClient

import mock_grc
from blueteam import active_directory, explainer, integration, linux_host, opnsense
from blueteam.__main__ import process
from blueteam.active_directory import ResponseError, set_account
from blueteam.anomaly import detect_anomalies, save_baseline
from blueteam.detector import detect
from blueteam.evaluate import evaluate, sensitivity
from blueteam.integration import find_run, grc_report, load_assets, load_runs, send_all, to_contract
from blueteam.linux_host import set_isolation
from blueteam.models import load_config, ROOT
from blueteam.normalizer import clean_ip, clean_user, normalize, normalize_all
from blueteam.store import Store
from tests.make_samples import KALI, USERS, Samples, baseline, scenarios


@pytest.fixture
def cfg():
    settings = load_config()
    settings["response"]["live_actions"] = []                      # tests simulate, whatever config.yaml says
    return settings


@pytest.fixture(autouse=True)
def no_docker_settings(monkeypatch):
    """Docker sets these. The tests must give the same result with and without them."""
    for name in ("GRC_URL", "GRC_TOKEN", "EXERCISE_RUN_ID", "LLM_URL", "SIMULATE_ALL"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture(autouse=True)
def dc01(monkeypatch):
    """Stands in for DC01, so no test can reach the real one. Remembers which accounts are disabled."""
    disabled = set()

    def fake(job):
        if job["password"] != "right":
            return {"ok": False, "error": "The user name or password is incorrect."}
        changed = (job["account"] in disabled) == job["enable"]
        (disabled.discard if job["enable"] else disabled.add)(job["account"])
        return {"ok": True, "changed": changed}
    monkeypatch.setattr(active_directory, "call", fake)
    return disabled


@pytest.fixture
def incidents(cfg):
    return detect(normalize_all(scenarios().alerts)[0], cfg)


def found(incidents, technique):
    return [i for i in incidents if i.technique == technique]


def firewall_alert(decoder, action):
    return {"id": "1", "timestamp": "2026-01-01T10:00:00.000+0200", "agent": {"name": "fw"},
            "decoder": {"name": decoder}, "rule": {"groups": []},
            "data": {"action": action, "srcip": KALI, "dstip": "192.168.88.10"}}


# Normalizing

def test_windows_events_use_the_time_they_happened():
    alert = {"id": "1", "timestamp": "2026-01-01T10:00:20.000+0000", "rule": {},
             "data": {"win": {"system": {"eventID": "4625", "systemTime": "2026-01-01T10:00:01.1234567Z"}}}}
    assert normalize(alert).time.second == 1
    alert["data"]["win"]["system"]["systemTime"] = "2020-01-01T10:00:01.1234567Z"      # wrong clock
    assert normalize(alert).time.second == 20

def test_ssh_login_after_many_failures_is_a_login():
    alert = {"id": "1", "timestamp": "2026-01-01T10:00:00.000+0000", "agent": {"name": "linux01"},
             "decoder": {"name": "sshd"}, "rule": {"id": "40112", "level": 12, "groups": ["syslog", "attacks"]},
             "full_log": f"Jan 1 10:00:00 linux01 sshd[9]: Accepted password for webadmin from {KALI} port 5 ssh2",
             "data": {"srcip": KALI, "dstuser": "webadmin"}}
    event = normalize(alert)
    assert (event.action, event.outcome, event.user, event.src_ip) == ("login", "success", "webadmin", KALI)
    alert["rule"] = {"id": "2502", "groups": ["syslog", "access_control", "authentication_failed"]}
    alert["full_log"] = f"Jan 1 10:00:00 linux01 sshd[9]: PAM 2 more authentication failures; rhost={KALI}"
    assert normalize(alert).action == "other"                      # a summary, not another attempt


def test_arp_attacker_is_identified_by_later_traffic_and_keeps_the_same_incident(cfg):
    s = Samples()
    s.arp(10, "arpwatch: changed ethernet address 192.168.88.10 0:c:29:aa:aa:a (0:c:29:20:c8:95)")
    early = detect(normalize_all(s.alerts)[0], cfg)
    assert len(early) == 1 and early[0].src_ip == ""               # one change is enough for a server
    s.dns(20, KALI, "www.example.com")
    s.alerts[-1]["data"]["ether"] = {"src_mac": "00:0c:29:aa:aa:0a"}
    late = detect(normalize_all(s.alerts)[0], cfg)
    assert [(i.incident_id, i.src_ip) for i in late] == [(early[0].incident_id, KALI)]


def test_dns_answers_are_not_counted_as_queries():
    s = Samples()
    s.dns(1, KALI, "www.example.com")
    s.alerts[0]["data"]["dns"]["type"] = "answer"
    assert normalize(s.alerts[0]).action == "other"


def test_two_firewall_vendors_become_the_same_event():
    a = normalize(firewall_alert("fortigate-firewall-v5", "deny"))
    b = normalize(firewall_alert("pf", "block"))
    assert (a.action, a.outcome, a.src_ip, a.dst_ip) == (b.action, b.outcome, b.src_ip, b.dst_ip)
    assert (a.vendor, b.vendor) == ("fortinet", "opnsense")
    assert a.time.hour == 8                                        # converted to UTC


def test_users_and_addresses_are_cleaned():
    assert clean_user("LAB\\Omar.Adel") == clean_user("omar.adel@LAB.LOCAL") == "omar.adel"
    assert clean_ip("::ffff:192.168.88.5") == "192.168.88.5"
    assert clean_ip("-") == clean_ip("::1") == clean_ip("not an ip") == ""


def test_bad_alerts_are_counted_and_duplicates_removed():
    good = firewall_alert("pf", "block")
    events, skipped = normalize_all([good, good, {}, {"id": "2"}, {**good, "id": "3", "timestamp": "yesterday"}])
    assert (len(events), skipped) == (1, 3)


# Detecting

def test_every_scenario_step_is_found(incidents):
    assert {i.technique for i in incidents} == {"T1110.003", "T1558.003", "T1110.001", "T1548.003",
                                                "T1053.003", "T1557.002", "T1071.004"}
    spray = found(incidents, "T1110.003")[0]
    assert spray.compromised_users == ["user10", "user17"]
    assert spray.facts["failed_logins"] == 18 and spray.facts["accounts_tried"] == 20
    assert len(spray.event_ids) == 20


def test_steps_are_joined_into_three_attack_cases(incidents):
    def case(technique):
        return found(incidents, technique)[0].case_id
    assert case("T1110.003") == case("T1558.003")
    assert case("T1110.001") == case("T1548.003") == case("T1053.003")
    assert case("T1557.002") == case("T1071.004")
    assert len({case("T1110.003"), case("T1110.001"), case("T1557.002")}) == 3


def test_normal_activity_is_quiet(cfg):
    assert detect(normalize_all(baseline().alerts)[0], cfg) == []


def test_spray_limit_is_exact(cfg):
    limit = cfg["rules"]["password_spray"]["min_users"]
    for count, expected in ((limit - 1, 0), (limit, 1)):
        s = Samples()
        for n in range(count):
            s.windows_login(n, USERS[n], KALI, ok=False)
        assert len(detect(normalize_all(s.alerts)[0], cfg)) == expected


def test_sudo_without_a_stolen_login_is_not_an_attack(cfg):
    s = Samples()
    s.sudo(0, "ahmed", "/usr/bin/apt update")
    assert detect(normalize_all(s.alerts)[0], cfg) == []


def test_running_twice_gives_the_same_ids(cfg, incidents):
    again = detect(normalize_all(scenarios().alerts)[0], cfg)
    assert [i.incident_id for i in again] == [i.incident_id for i in incidents]


# Machine learning

def test_model_stays_off_without_enough_baseline(cfg, tmp_path):
    events = normalize_all(scenarios().alerts)[0]
    assert detect_anomalies(events, [], cfg, tmp_path / "none.csv")[0] == []
    save_baseline(events[:3], cfg, tmp_path / "small.csv")
    result, note = detect_anomalies(events, [], cfg, tmp_path / "small.csv")
    assert result == [] and "off" in note


def test_model_gives_reasons_and_proposes_no_action(cfg, tmp_path):
    save_baseline(normalize_all(baseline().alerts)[0], cfg, tmp_path / "base.csv")
    s = Samples()
    for n in range(7):                                             # one below the rule limit
        s.windows_login(n, USERS[n], KALI, ok=False)
    events = normalize_all(s.alerts)[0]
    assert detect(events, cfg) == []
    result, _ = detect_anomalies(events, [], cfg, tmp_path / "base.csv")
    assert len(result) == 1 and result[0].reasons
    store = Store(tmp_path / "t.db")
    store.save(result[0], {}, cfg, live=False)
    assert store.actions() == []


# Explaining

@pytest.mark.parametrize("reply, accepted", [
    ("An address failed to log in to 18 accounts and then opened 2.", True),
    ("There were 99 failed logins.", False),
    ("This is a brute-force attack on 18 accounts.", False),
    ("", False),
])
def test_llm_text_is_checked_against_the_evidence(cfg, incidents, monkeypatch, reply, accepted):
    class Reply:
        def raise_for_status(self): pass
        def json(self): return {"response": reply}
    monkeypatch.setattr(explainer.requests, "post", lambda *a, **k: Reply())
    text, note = explainer.llm_summary(found(incidents, "T1110.003")[0].to_dict(), cfg)
    assert bool(text) == accepted and note


def test_plain_explanation_works_without_the_llm(cfg, incidents, monkeypatch):
    def offline(*args, **kwargs):
        raise explainer.requests.ConnectionError
    monkeypatch.setattr(explainer.requests, "post", offline)
    item = found(incidents, "T1110.003")[0].to_dict()
    assert explainer.llm_summary(item, cfg)[0] == ""
    assert "18 different accounts" in explainer.plain_explanation(item)


# Responding

def save_all(incidents, cfg, path, live=False):
    store = Store(path)
    for incident in incidents:
        store.save(incident, {}, cfg, live)
    return store


def test_high_impact_actions_wait_and_low_impact_run(cfg, incidents, tmp_path):
    store = save_all(incidents, cfg, tmp_path / "t.db")
    for action in store.actions():
        assert action["status"] == ("simulated" if action["kind"] == "block_ip" else "pending")


def test_a_decision_needs_a_name_and_counts_once(cfg, incidents, tmp_path):
    store = save_all(incidents, cfg, tmp_path / "t.db")
    first, second = [a["action_id"] for a in store.actions() if a["kind"] == "disable_account"][:2]
    with pytest.raises(ValueError):
        store.decide(first, True, "  ", cfg)
    assert store.decide(first, True, "Ahmed", cfg) is True
    assert store.decide(first, False, "Someone", cfg) is False
    assert store.decide(second, False, "Ahmed", cfg) is True
    status = {a["action_id"]: a["status"] for a in store.actions()}
    assert (status[first], status[second]) == ("simulated", "rejected")
    save_all(incidents, cfg, tmp_path / "t.db")                    # detecting again must not reopen it
    assert {a["action_id"]: a["status"] for a in store.actions()} == status


def test_protected_machines_are_never_blocked(cfg, tmp_path):
    s = Samples()
    for n in range(10):
        s.windows_login(n, USERS[n], "192.168.88.130", ok=False)
    store = save_all(detect(normalize_all(s.alerts)[0], cfg), cfg, tmp_path / "t.db")
    assert [a["status"] for a in store.actions()] == ["refused"]


@pytest.fixture(autouse=True)
def linux01(monkeypatch):
    """Stands in for linux01. Remembers the words that were sent to it."""
    words = []

    def fake(address, word, settings):
        words.append((address, word))
        return {"isolate": "isolated", "release": "open"}[word]
    monkeypatch.setattr(linux_host, "call", fake)
    return words


def test_one_approval_isolates_the_linux_machine_and_undo_connects_it(cfg, incidents, tmp_path, linux01):
    cfg["response"]["live_actions"] = ["isolate_host"]
    case = [i for i in incidents if i.host == "linux01" and i.severity == "critical"]
    store = save_all(case, cfg, tmp_path / "t.db")
    asked = [a for a in store.actions() if a["kind"] == "isolate_host"]
    assert len(asked) == 2 and linux01 == []                       # sudo and cron both ask, nobody approved yet
    store.decide(asked[0]["action_id"], True, "Ahmed", cfg)
    store.undo(asked[0]["action_id"], "Ahmed", cfg)
    assert linux01 == [("192.168.88.20", "isolate"), ("192.168.88.20", "release")]
    assert states(store, "linux01") == {"undone"}


def test_only_listed_machines_can_be_isolated(cfg, linux01, monkeypatch):
    with pytest.raises(ResponseError):
        set_isolation("DC01", True, cfg)
    assert linux01 == []
    monkeypatch.setattr(linux_host, "call", lambda *a: "open")     # it said nothing changed
    with pytest.raises(ResponseError):
        set_isolation("linux01", True, cfg)


def windows_case(incidents):
    """The spraying and the Kerberoasting that followed it, which both want the same account disabled."""
    roast = found(incidents, "T1558.003")[0]
    return [i for i in incidents if i.case_id == roast.case_id], roast.compromised_users[0]


def states(store, target):
    return {a["status"] for a in store.actions() if a["target"] == target}


def test_one_approval_disables_the_account_for_the_whole_case_and_undo_restores_it(cfg, incidents, tmp_path, dc01):
    cfg["response"]["live_actions"] = ["disable_account"]
    case, user = windows_case(incidents)
    store = save_all(case, cfg, tmp_path / "t.db")
    actions = [a for a in store.actions() if a["target"] == user]
    assert len(actions) == 2 and dc01 == set()                     # nothing happens before approval

    store.decide(actions[0]["action_id"], True, "Ahmed", cfg, "wrong")
    assert states(store, user) == {"failed"} and dc01 == set()
    store.decide(actions[0]["action_id"], True, "Ahmed", cfg, "right")
    assert states(store, user) == {"done"} and dc01 == {user}
    assert "right" not in str(store.rows("SELECT * FROM audit") + store.actions())

    with pytest.raises(ResponseError):
        store.undo(actions[1]["action_id"], "Ahmed", cfg, "wrong")
    assert states(store, user) == {"done"}
    store.undo(actions[1]["action_id"], "Ahmed", cfg, "right")
    assert states(store, user) == {"undone"} and dc01 == set()


def test_a_later_step_does_not_ask_again_for_a_disabled_account(cfg, incidents, tmp_path, dc01):
    cfg["response"]["live_actions"] = ["disable_account"]
    case, user = windows_case(incidents)
    store = save_all(case[:1], cfg, tmp_path / "t.db")
    first = next(a for a in store.actions() if a["target"] == user)
    store.decide(first["action_id"], True, "Ahmed", cfg, "right")
    save_all(case, cfg, tmp_path / "t.db")
    assert states(store, user) == {"done"}


@pytest.mark.parametrize("name", ["administrator", "svc_blueteam", "a)(cn=*", ""])
def test_some_accounts_can_never_be_disabled(cfg, name, dc01):
    with pytest.raises(ResponseError):
        set_account(name, False, cfg, "right")
    assert dc01 == set()


def test_live_action_without_a_connection_fails_openly(cfg, incidents, tmp_path):
    live = copy.deepcopy(cfg)
    live["response"]["live_actions"] = ["block_ip"]
    live["response"]["opnsense"]["fingerprint"] = ""             # the firewall was never set up
    store = Store(tmp_path / "t.db")
    store.save(found(incidents, "T1071.004")[0], {}, live, live=True)
    assert store.actions()[0]["status"] == "failed"


# Exchanging and measuring

@pytest.fixture
def grc(cfg, monkeypatch, tmp_path):
    """Sends our requests to the mock GRC API without a network."""
    mock_grc.RECEIVED.clear()
    api = TestClient(mock_grc.app)
    cfg["integration"].update(grc_url="http://grc", exercise_run_id="RUN-2026-001",
                              assets_cache=str(tmp_path / "cache.json"))
    monkeypatch.setattr(integration.requests, "get", lambda url, timeout, **more: api.get(url[len("http://grc"):], **more))
    monkeypatch.setattr(integration.requests, "post", lambda url, timeout, **more: api.post(url[len("http://grc"):], **more))
    return api


def reports_of(store):
    return [grc_report(i, store.actions(i["incident_id"])) for i in store.incidents()]


def test_grc_accepts_our_reports_once(cfg, incidents, tmp_path, grc):
    store = save_all(incidents, cfg, tmp_path / "t.db")
    reports = reports_of(store)
    assert all(r["mttd_sec"] is None for r in reports)             # replayed logs have no detection time
    assert all(line.endswith(": accepted") for line in send_all(reports, store, cfg))
    assert all(line.endswith(": duplicate_ignored") for line in send_all(reports, store, cfg))
    assert len(grc.get("/api/v1/incidents").json()) == len(incidents)

    reports[0]["mttd_sec"] = 8.3                                   # a change is an update, not a second incident
    assert send_all(reports[:1], store, cfg)[0].endswith(": accepted")
    received = grc.get("/api/v1/incidents").json()
    assert len(received) == len(incidents) and received[0]["mttd_sec"] == 8


def test_contained_is_not_reported_as_fixed(cfg):
    report = {"incident_id": "INC-1", "exercise_run_id": "RUN-2026-001", "target_asset": "DC01",
              "mitre_technique_id": "T1110.003", "mttd_sec": 8.3, "mttc_sec": 0.9, "mttr_sec": 0.9,
              "containment_action": "block_ip:1.2.3.4", "residual_status": "contained"}
    body, _ = to_contract(report, [], cfg)
    assert (body["residual_status"], body["incident_status"]) == ("retest_pending", "contained")
    body, _ = to_contract({**report, "residual_status": "simulated_only"}, [], cfg)
    assert (body["residual_status"], body["incident_status"]) == ("open", "suspected")


@pytest.mark.parametrize("change", [{"exercise_run_id": None}, {"mitre_technique_id": "ANOMALY"}, {"target_asset": "wazuh"}])
def test_reports_that_grc_cannot_take_are_named(cfg, change):
    report = {"incident_id": "INC-1", "exercise_run_id": "RUN-2026-001", "target_asset": "DC01",
              "mitre_technique_id": "T1110.003", **change}
    body, reason = to_contract(report, [], cfg)
    assert body is None and reason


def test_grc_asset_numbers_become_machine_names(cfg, grc, monkeypatch):
    answer = [{"asset_id": "AST-005", "hostname": None, "ip_or_url": None, "criticality_tier": "Critical"},
              {"asset_id": "AST-009", "hostname": "LINUX01.lab.local", "ip_or_url": "10.0.0.9", "criticality_tier": "High"}]
    monkeypatch.setattr(mock_grc, "ASSETS", answer)
    assets, note = load_assets(cfg)
    assert note == ""
    assert (assets["dc01"]["asset_id"], assets["dc01"]["ip_or_url"]) == ("AST-005", "192.168.88.10")
    assert assets["linux01"]["ip_or_url"] == "10.0.0.9"


def test_detection_goes_on_when_grc_is_down(cfg, grc, monkeypatch, tmp_path):
    def down(*args, **more):
        raise requests.ConnectionError
    monkeypatch.setattr(mock_grc, "ASSETS", [{"asset_id": "AST-005", "criticality_tier": "High"}])
    load_assets(cfg)                                               # fills the cache
    monkeypatch.setattr(integration.requests, "get", down)
    monkeypatch.setattr(integration.requests, "post", down)
    store = Store(tmp_path / "t.db")
    process(scenarios().alerts, cfg, store, live=True)
    assert store.incidents()
    assets, note = load_assets(cfg)
    assert assets["dc01"]["criticality_tier"] == "High" and "last good answer" in note
    assert "did not answer" in send_all(reports_of(store), store, cfg)[-1]


@pytest.mark.parametrize("answer", [None, "text", {"assets": 5}, [{"no": "id"}], [None]])
def test_a_broken_asset_list_is_not_used(cfg, grc, monkeypatch, answer):
    monkeypatch.setattr(integration.requests, "get", lambda *a, **k: type("Reply", (), {
        "raise_for_status": lambda self: None, "json": lambda self: answer})())
    assets, note = load_assets(cfg)
    assert assets["dc01"]["criticality_tier"] == 1 and "our own asset file" in note


def test_a_missed_step_is_not_hidden_by_the_next_one(tmp_path):
    truth = tmp_path / "truth.csv"
    truth.write_text("exercise_run_id,mitre_technique_id,source_ip,target,start_utc,end_utc\n"
                     f"RUN-2026-001,T1548.003,{KALI},linux01,2026-01-01T10:00:00Z,2026-01-01T10:00:01Z\n"
                     f"RUN-2026-002,T1053.003,{KALI},linux01,2026-01-01T10:00:06Z,2026-01-01T10:00:07Z\n")
    runs = load_runs(truth)
    cron = {"incident_id": "INC-1", "technique": "T1053.003", "severity": "high", "host": "linux01", "src_ip": "",
            "synthetic": True, "start": "2026-01-01T10:00:08+00:00", "end": "2026-01-01T10:00:08+00:00"}
    assert find_run(cron, runs)["exercise_run_id"] == "RUN-2026-002"
    result = evaluate([cron], runs, {})
    assert (result["tp"], result["fn"]) == (1, 1)


def test_scores_count_the_missed_attack_and_the_false_alarm(cfg, incidents, tmp_path):
    truth = tmp_path / "truth.csv"
    with open(truth, "w", newline="") as out:
        writer = csv.writer(out)
        writer.writerow(["exercise_run_id", "mitre_technique_id", "source_ip", "target", "start_utc", "end_utc"])
        writer.writerows(scenarios().runs)
    runs, assets = load_runs(truth), load_assets(cfg)[0]
    result = evaluate([i.to_dict() for i in incidents], runs, assets)
    # Missed: the slow spray. False alarm: the administrator who edited cron.
    assert (result["tp"], result["fn"], result["fp"], result["tn"]) == (7, 1, 1, 2)
    assert result["precision"] == result["recall"] == 0.875
    assert result["synthetic"] and result["incidents_outside_runs"] == []
    table = sensitivity(normalize_all(scenarios().alerts)[0], runs, assets, cfg)
    recalls = [row["recall"] for row in table]
    assert recalls == sorted(recalls, reverse=True) and recalls[0] > recalls[-1]


# Blocking on the firewall

@pytest.fixture
def firewall(monkeypatch):
    """Stands in for OPNsense. Remembers the blocked addresses and every request."""
    state = {"list": set(), "asked": []}

    def fake(path, settings, data=None):
        state["asked"].append(path)
        if "/add/" in path:
            state["list"].add(data["address"])
        elif "/delete/" in path:
            state["list"].discard(data["address"])
        return {"rows": [{"ip": ip} for ip in state["list"]]}
    monkeypatch.setattr(opnsense, "call", fake)
    return state


def test_block_is_automatic_and_ends_after_the_limit(cfg, incidents, firewall, tmp_path):
    cfg["response"]["live_actions"] = ["block_ip"]
    store, spray = Store(tmp_path / "a.db"), found(incidents, "T1110.003")[0]
    store.save(spray, {}, cfg, live=True)
    assert firewall["list"] == {KALI} and "diagnostics/firewall/kill_states" in firewall["asked"]
    store.end_old_blocks(cfg)
    assert firewall["list"] == {KALI}                              # still fresh
    store.run("UPDATE actions SET finished_at='2026-01-01T00:00:00+00:00' WHERE kind='block_ip'")
    store.end_old_blocks(cfg)
    assert firewall["list"] == set()
    assert "undone" in {a["status"] for a in store.actions() if a["kind"] == "block_ip"}


def test_replaying_old_logs_never_blocks(cfg, incidents, firewall, tmp_path):
    cfg["response"]["live_actions"] = ["block_ip"]
    Store(tmp_path / "a.db").save(found(incidents, "T1110.003")[0], {}, cfg, live=False)
    assert firewall["asked"] == []


@pytest.mark.parametrize("address", ["192.168.88.10", "192.168.116.1", "8.8.8.8"])
def test_servers_and_outside_addresses_cannot_be_blocked(cfg, firewall, address):
    with pytest.raises(ResponseError):
        opnsense.set_block(address, True, cfg)
    assert firewall["asked"] == []


def test_dashboard_page_opens(monkeypatch):
    from streamlit.testing.v1 import AppTest
    monkeypatch.setenv("SIMULATE_ALL", "1")
    page = AppTest.from_file(str(ROOT / "dashboard.py"), default_timeout=60).run()
    assert not page.exception
    assert [tab.label for tab in page.tabs] == ["Attacks", "Assets and GRC", "Evaluation", "History"]


def test_a_second_block_in_the_same_case_has_its_own_undo(cfg, monkeypatch, tmp_path):
    """The attacker was blocked, released, and blocked again by a later step of the same case."""
    from streamlit.testing.v1 import AppTest
    store = save_all(detect(normalize_all(scenarios().alerts)[0], cfg), cfg, tmp_path / "t.db")
    blocks = [a for a in store.actions() if a["kind"] == "block_ip"]
    twins = next([a, *same] for a in blocks if (same := store.same_actions(a["action_id"])))
    store.run("UPDATE actions SET status='undone' WHERE kind='block_ip'")
    store.run("UPDATE actions SET status='done' WHERE action_id=?", (twins[1]["action_id"],))
    monkeypatch.setattr("blueteam.models.load_config", lambda: {**cfg, "paths": {**cfg["paths"], "database": str(tmp_path / "t.db")}})
    page = AppTest.from_file(str(ROOT / "dashboard.py"), default_timeout=60).run()
    assert not page.exception
    assert [b.key for b in page.button if b.label == "Undo"] == [f"undo-{twins[1]['action_id']}"]
