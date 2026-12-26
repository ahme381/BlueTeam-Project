# CNC 411 Blue Team

Collects alerts from Wazuh, turns them into one common format, detects multi-stage attacks, explains each decision with evidence, and proposes a response that a person approves.

## Architecture

```mermaid
flowchart LR
    subgraph Attacker network
        K[Kali]
    end
    F[OPNsense firewall]
    subgraph Server network
        D[DC01: Windows, AD, Sysmon]
        L[linux01: auditd, Suricata, arpwatch]
        W[Wazuh]
    end
    K --> F --> D & L
    D & L -->|logs| W
    W -->|alerts| N[Normalizer]
    N --> R[Rules] & M[ML model]
    R & M --> E[Incident with evidence]
    E --> P{Policy}
    P -->|automatic| B[Block address]
    P -->|person approves| A[Disable account, isolate machine]
    B --> F
    A --> D & L
    G[GRC] -->|asset criticality| E
    RT[Red team runs] -->|run ID| Q
    E --> Q[Report: MTTD, MTTC, MTTR] --> G
```

## Prerequisites

- Python 3.11, or Docker for the demo on sample data.
- For the real lab: VMware Workstation, about 16 GB of free RAM, and the machines described in `lab/LAB-SETUP.md`.
- Optional: Ollama with `llama3.2:3b` for the AI summary.

## Files

| File | What it does |
|---|---|
| `config.yaml` | Limits, addresses and settings |
| `blueteam/collector.py` | Reads alerts from a file or from Wazuh |
| `blueteam/normalizer.py` | Windows, Linux, Suricata, FortiGate and OPNsense logs become one `Event` format |
| `blueteam/detector.py` | Detection rules, and joining steps into one attack case |
| `blueteam/anomaly.py` | Model that flags activity unlike the normal baseline |
| `blueteam/explainer.py` | Explanation from evidence, and the checked LLM summary |
| `blueteam/responder.py` | Which action fits, and which needs approval |
| `blueteam/active_directory.py` | Disables and enables lab accounts on DC01, using `ad_account.ps1` |
| `blueteam/linux_host.py` | Isolates linux01 and connects it again |
| `blueteam/opnsense.py` | Blocks and unblocks addresses through the OPNsense API |
| `blueteam/store.py` | Incidents, approvals and audit trail in SQLite |
| `blueteam/integration.py` | GRC and Red team data |
| `blueteam/evaluate.py` | Confusion matrix, precision, recall, F1, accuracy |
| `dashboard.py` | Analyst page |
| `mock_grc.py` | Stand-in for the GRC API |
| `lab/` | Scripts that build the lab, run the attacks and make normal activity |
| `Dockerfile`, `docker-compose.yml`, `docker/demo.sh` | Dashboard and mock GRC API in containers |

## Detected techniques

| MITRE ID | Technique | Response |
|---|---|---|
| T1110.003 | Password spraying | Block address, disable stolen accounts (approval) |
| T1558.003 | Kerberoasting | Disable account (approval) |
| T1110.001 | Password guessing | Block address |
| T1548.003 | sudo after a stolen login | Isolate machine (approval) |
| T1053.003 | cron change | Isolate machine if it follows a stolen login (approval) |
| T1557.002 | ARP poisoning | Block address, if the attacker is identified |
| T1071.004 | DNS tunneling | Block address |
| ANOMALY | Unusual activity | None, an analyst reviews it |

## Run it

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m pytest
```

Try it without a lab, on synthetic data:

```powershell
python tests/make_samples.py
python -m blueteam baseline data/samples/synthetic_baseline.jsonl
python -m blueteam replay data/samples/synthetic_attacks.jsonl
python -m blueteam evaluate data/samples/synthetic_attacks.jsonl data/samples/synthetic_attacks_truth.csv
python -m streamlit run dashboard.py
```

Synthetic data only proves that the code runs. Its scores are not results. Before using lab data, delete `data/out` so that nothing synthetic remains.

## Run it with Docker

Nothing else has to be installed. This starts the dashboard and the mock GRC API on the sample data:

```
docker compose up --build
```

Open http://localhost:8501. The reports that GRC received are at http://localhost:8100/api/v1/incidents. Stop with `docker compose down`, and add `-v` to also forget the saved incidents.

Every action is simulated in Docker, because the lab machines are not there. The sample data is synthetic, so its scores are not results. `.github/workflows/test.yml` builds the image on GitHub, runs the tests in it and starts the demo after every push.

## Connect to Wazuh

Reading alerts was tested on 2026-12-25. The Wazuh database only listens inside its own VM, so it is reached through an SSH tunnel:

```powershell
ssh -L 9200:127.0.0.1:9200 wazuh-user@192.168.88.130
```

Put the Wazuh root certificate in `certs/root-ca.pem`. Then, in a second window:

```powershell
python -m blueteam live
```

The Wazuh user and password are asked for and never saved.

## Real actions

Run `lab/setup-response-account.ps1` once inside DC01. It creates `svc_blueteam`, which can only change the enabled state (`userAccountControl`) of accounts in `OU=LabUsers`. Its password is typed in the dashboard and kept in memory only.

Run `lab/setup-linux01.ps1` once on the host. It prepares linux01 and an SSH key that can only isolate or release it.

Blocking uses the OPNsense REST API. Put its key file in `~/.ssh/opnsense_apikey.txt` and the SHA-256 fingerprint of its certificate in `config.yaml`. The policy blocks without approval, for 30 minutes, and never a protected address. Replaying old logs never causes a real action.

`live_actions` in `config.yaml` decides what is real. `[]` simulates everything.

To repeat the demo: press Undo for each finished action, stop live detection, run `python -m blueteam new-session`, and start live detection again.

## Settings by environment variable

| Variable | Effect |
|---|---|
| `GRC_URL` | Address of the GRC API. Empty uses `data/mock/assets_profile.json` |
| `GRC_TOKEN` | The `blue` token of the GRC project. Never write it in a file that is committed |
| `EXERCISE_RUN_ID` | For a live exercise: the run ID for reports that match no run in `runs_file` |
| `LLM_URL` | Address of Ollama |
| `SIMULATE_ALL` | Any value turns every action into a simulation |

Passwords for the lab actions are typed when needed and never saved.

## API

`mock_grc.py` stands in for the GRC team. Start it with `python -m uvicorn mock_grc:app --port 8100`. Its live documentation is at http://127.0.0.1:8100/docs.

| Method and path | Purpose |
|---|---|
| `GET /api/v1/assets/profile` | Asset profiles: `asset_id`, `ip_or_url`, `criticality_tier`, `mtd_minutes`, `rpo_minutes`, `applicable_standards` |
| `POST /api/v1/incidents` | Receives one incident report, in the format of the shared contract. The header `X-Exercise-Run-ID` must match `exercise_run_id` |
| `GET /api/v1/incidents` | Everything received so far |

One real report from the lab, as GRC receives it:

```json
{
  "incident_id": "c8f2f189-7228-4b3c-954a-5eeed0b2442b",
  "exercise_run_id": "RUN-2026-013",
  "target_asset": "AST-005",
  "mitre_technique_id": "T1110.003",
  "mttd_sec": 8,
  "mttc_sec": 1,
  "mttr_sec": null,
  "containment_action": "block_ip:192.168.116.129",
  "residual_status": "open",
  "incident_status": "suspected",
  "version": 1798322546,
  "timestamp": "2026-12-26T22:02:26.584Z"
}
```

The dashboard shows our own IDs, machine names and exact times. `to_contract` in `blueteam/integration.py` turns them into this format when sending.

## Connect to the real GRC project

Tested on 2026-12-27 with the CNC 419 project on the same computer: 10 lab incidents were accepted, and sending them again created no duplicates.

```powershell
$env:GRC_URL = "http://127.0.0.1:8000"
$env:GRC_TOKEN = "the blue token from SERVICE_TOKENS in the .env file of GRC"
$env:EXERCISE_RUN_ID = "RUN-2026-001"
python -m streamlit run dashboard.py
```

Then press **Send to GRC** in the tab "Assets and GRC". Set the same variables in the window that runs `python -m blueteam live`.

- GRC numbers its assets. `asset_ids` in `config.yaml` says that DC01 is AST-005 and LINUX01 is AST-003. A `hostname` in the GRC register is used first.
- If GRC is down, detection goes on with its last good asset list, or with our own file. Reports can be sent again later.
- A contained attack is sent as `retest_pending`, because only a new test shows that the weakness is gone.
- Not sent: `ANOMALY` incidents, which have no MITRE number, and incidents without a run ID.

## Lab scripts

The attack scripts refuse every target except the two lab machines. The lab passwords were replaced with `CHANGE-ME-...`: choose your own, the same in the setup script and the attack script, before running them.

## Known limits

- The firewall only sees traffic between the two networks. An attacker inside the server network is not stopped by it.
- Logs of the firewall itself are not sent to Wazuh yet.

- Isolation is a firewall rule set inside linux01. It ends if that machine restarts, and an attacker who is root there could remove it.
- Disabling an account stops new logins. Sessions and Kerberos tickets that already exist can keep working for a while.
- MTTD, MTTC and MTTR are only filled in for live detection with real actions.
- By default Wazuh hides Kerberos ticket requests (4769) from other machines, because its rule 92651 has level 0. Kerberoasting was missed in RUN-2026-002 for this reason. Run `lab/install-wazuh-rules.sh` on the Wazuh VM to add our rule.
- Wazuh also hides Suricata DNS events (rule 86603, level 0). The same script adds a rule for them. `lab/setup-sensors.ps1` turns on arpwatch and card addresses in Suricata.
- FortiGate and OPNsense logs are normalized, but only tested with made-up alerts.
- The LLM check catches invented numbers and wrong attack names, not wrong meaning. In a test it wrote that credentials were stolen when only a ticket was requested. The plain explanation is the reliable one.
- Password spraying slower than the rule limit is only caught by the model, which also raises more false alarms.

## Lab notes

Stop the VMware NAT service before attacks, but only after every VM is on. A VM started while it is stopped gets no network link. To fix that, start the service, disconnect and connect the network card in VMware, then stop the service again.
