# CNC 411 Blue Team lab: setup record

Last updated: 25 December 2026. Real passwords are not written in this file.

## Virtual machines (VMware Workstation 16.2.3)

| VM | Role | OS / version | IP | RAM | CPU | Files |
|---|---|---|---|---|---|---|
| Windows Server 2019 (VMware label only) | Domain controller `DC01` | Windows Server 2022 Standard Evaluation, build 20348 | 192.168.88.10 (static) | 4 GB | 2 | `D:\VMs\Windows Server 2019` |
| Wazuh | SIEM server | Wazuh 4.14.12 OVA | 192.168.88.130 (DHCP) | 6 GB | 4 | `D:\VMs\Wazuh` |
| Kali | Attacker | Kali Linux, moved from VirtualBox | DHCP | 2 GB | 1 | `D:\VMs\Kali` |
| Ubuntu-Target | Linux victim `linux01` | Ubuntu Server 24.04.5 LTS, command line only | 192.168.88.20 (static) | 2 GB | 1 | `D:\VMs\Ubuntu-Target` |

## Network

- All VMs use VMnet8 (NAT), subnet 192.168.88.0/24, gateway 192.168.88.2.
- DHCP range: 192.168.88.128 to 192.168.88.254.
- Never use Bridged mode for these VMs.
- Before any attack, cut internet access from the VMs. On the host, in PowerShell as Administrator: `Stop-Service "VMware NAT Service"`. To restore it: `Start-Service "VMware NAT Service"`.

## DC01 configuration

1. Time zone: Egypt Standard Time. Computer name: `DC01`.
2. Static IP 192.168.88.10/24. DNS was 192.168.88.2 before the domain was created.
3. Active Directory: new forest `lab.local`, NetBIOS name `LAB`, DNS installed.
4. VMware Tools installed.
5. `setup-ad-users.ps1` was run: OU `LabUsers`, 20 synthetic users, service account `svc_sql` with SPN `MSSQLSvc/sql01.lab.local:1433`, and 6 audit subcategories enabled.
6. Wazuh agent 4.14.12 installed as `DC01`, reporting to 192.168.88.130.
7. Sysmon installed by `setup-sysmon.ps1` with the SwiftOnSecurity settings. The agent reads `Microsoft-Windows-Sysmon/Operational`. Backup of the agent settings: `ossec.conf.before-sysmon`.

Log in as `LAB\Administrator`.

## linux01 configuration

- Created by `new-ubuntu-vm.ps1`, with installer settings from `ubuntu-seed/user-data`.
- Login user: `ahmed`. Time zone: Africa/Cairo.
- Included in the installation: OpenSSH server, auditd, open-vm-tools.
- Connect from the host with `ssh ahmed@192.168.88.20`.
- Wazuh agent 4.14.12 installed as `linux01`, reporting to 192.168.88.130.
- Suricata installed, listening on `ens33` (changed from `eth0` in `/etc/suricata/suricata.yaml`). `suricata-update` was run: 53,748 rules loaded, 0 failed.
- `arpwatch` 2.1a15 installed after the `linux-ready` snapshot. Turned on and connected to Wazuh by `setup-sensors.sh`.

Audit rules in `/etc/audit/rules.d/lab.rules` (loaded with `sudo augenrules --load`):

```text
-a always,exit -F arch=b64 -S execve -F auid>=1000 -F auid!=4294967295 -k audit-wazuh-c
-w /etc/crontab -p wa -k audit-wazuh-w
-w /etc/cron.d -p wa -k audit-wazuh-w
-w /var/spool/cron/crontabs -p wa -k audit-wazuh-w
```

Block added once at the end of `/var/ossec/etc/ossec.conf`, followed by an agent restart:

```xml
<ossec_config>
  <localfile>
    <log_format>audit</log_format>
    <location>/var/log/audit/audit.log</location>
  </localfile>
  <localfile>
    <log_format>json</log_format>
    <location>/var/log/suricata/eve.json</location>
  </localfile>
</ossec_config>
```

## Kali configuration

- Login user: `ahmedhisham`. SSH is enabled. IP from DHCP: 192.168.88.128 on the server network, or 192.168.116.129 behind the firewall (VMware Host-only). ARP poisoning needs the server network, the other attacks work from both.
- `netexec` 1.4.0 was already installed. `open-vm-tools-desktop` 13.0.10 added.
- Only 3 GB free on its disk: do not run `apt upgrade`.
- No Wazuh agent, because it is the attacker.
- Attack tools checked and present: `nxc`, `impacket-GetUserSPNs`, `john`, `hydra`, `arpspoof`, `iodine`.

## Host tools (Windows 11)

- Git 2.56.1 installed.
- Python 3.11.9. Project libraries are in `D:\BlueTeam-Project\.venv`, listed in `D:\BlueTeam-Project\requirements.txt`.
- Ollama 0.40.26, listening on 127.0.0.1:11434 only. Model `llama3.2:3b`, stored in `D:\Ollama\models` (user variable `OLLAMA_MODELS`).
- The model must run on the CPU: send `"num_gpu": 0` in the request options. On the GPU it crashes, because NVIDIA driver 555.99 is too old for this Ollama version. Measured CPU speed: about 7 tokens per second.

## Wazuh

- Dashboard: https://192.168.88.130 (self-signed certificate warning is expected).
- Desktop shortcut on the host: `Wazuh Dashboard`. The Wazuh VM must be running first.
- Network adapter changed from Bridged to NAT after import.
- Do not upgrade to 5.x during the project.

## Checks that passed

- Agent `DC01` shows as Active in the dashboard.
- Two wrong passwords on DC01 appeared as rule 60122 (Logon Failure), and the correct login as rule 60106.
- The `linux01` agent reported `connected`, and its commands appeared in the dashboard as rule 80792.
- Suricata wrote alerts to `fast.log` on `linux01` (Spotify broadcast traffic from the host, harmless).
- Suricata alerts from `linux01` appeared in the dashboard as rule 86601.
- Sysmon events from `DC01` appeared in the dashboard (37 hits, for example rule 92027).

## Snapshots

| VM | Snapshot | State |
|---|---|---|
| Windows Server | `before-AD` | Taken: before Active Directory |
| Windows Server | `AD-ready` | Taken: domain, users and Wazuh agent ready |
| Windows Server | `sysmon-ready` | Taken: same as `AD-ready`, plus Sysmon |
| Wazuh | `wazuh-ready` | Taken: DC01 connected. Older than `linux01`: after going back to it, `linux01` must be registered again |
| Ubuntu | `linux-ready` | Taken: agent, auditd and Suricata configured |
| Kali | `kali-clean` | Taken: right after the move from VirtualBox |
| Kali | `lab-ready` | Taken: VMware tools added, attack tools checked |
| Ubuntu | `lab-ready` | Taken: same as `linux-ready`, plus arpwatch |
| Wazuh | `lab-ready` | Taken: DC01 and linux01 both registered. **Use this one, not `wazuh-ready`** |

To return the whole lab to its state before any attack: `sysmon-ready` on Windows Server and `lab-ready` on the other three. All were taken with the VMs shut down.

## Downloads kept in `D:\VMs\ISO`

- `SERVER_EVAL_x64FRE_en-us.iso` (Windows Server 2022)
- `ubuntu-24.04.5-live-server-amd64.iso` (SHA256 verified)
- `wazuh-4.14.12.ova` (SHA512 verified)

## Scripts

- `setup-ad-users.ps1`: run on DC01. Already used.
- `setup-sysmon.ps1`: run on DC01. Already used.
- `attack-password-spray.sh`: run on Kali. Needs `netexec` (already on Kali).

## Next steps

1. Run the first attack, then build the detection code on the real logs.
2. Teammate: FortiGate and OPNsense.

## OPNsense firewall

- OPNsense 26.7, VM made by `new-opnsense-vm.ps1`. LAN 192.168.88.5 (VMnet8, NAT), WAN 192.168.116.5 (VMnet1, Host-only).
- External alias `BLOCKED_IPS`. WAN rules, in this order: block source `BLOCKED_IPS`, then pass the WAN network to the LAN network. Both are logged.
- API user `blueteam` with two privileges only: `Diagnostics: PF Table IP addresses` and `Diagnostics: Show States`. It cannot change rules, aliases or users.
- The alias is emptied when the firewall restarts.
- Way back to the attacker network: `setup-route.ps1` for linux01, and on DC01 `route -p add 192.168.116.0 mask 255.255.255.0 192.168.88.5`.
- Its clock is 2 hours ahead, because it reads the PC's local time as UTC.
