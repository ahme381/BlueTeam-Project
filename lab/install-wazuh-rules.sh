#!/usr/bin/env bash
# CNC 411 lab - adds our Wazuh rules. Run on the Wazuh VM: sudo bash install-rules.sh
#
# Why: Wazuh rule 92651 has level 0, so it hides every Kerberos ticket request
# (event 4769) that comes from another machine. That hides Kerberoasting.
# Rule 86603 does the same to every DNS query seen by Suricata.
set -euo pipefail

[[ $EUID -eq 0 ]] || { echo "Run it with sudo." >&2; exit 1; }
[[ -x /var/ossec/bin/wazuh-analysisd ]] || { echo "This is not the Wazuh server." >&2; exit 1; }

FILE=/var/ossec/etc/rules/blueteam_rules.xml
OLD="$(mktemp)"
HAD_OLD=no
if [[ -f "$FILE" ]]; then cp "$FILE" "$OLD"; HAD_OLD=yes; fi

cat > "$FILE" <<'RULES'
<group name="windows,blueteam,">
  <rule id="100100" level="3">
    <if_sid>92651</if_sid>
    <field name="win.system.eventID">^4769$</field>
    <description>Kerberos service ticket: $(win.eventdata.targetUserName) asked for $(win.eventdata.serviceName) from $(win.eventdata.ipAddress)</description>
    <options>no_full_log</options>
  </rule>
</group>

<group name="ids,suricata,blueteam,">
  <rule id="100110" level="3">
    <if_sid>86603</if_sid>
    <field name="dns.type">^query$|^request$</field>
    <description>DNS query from $(src_ip): $(dns.rrname)</description>
    <options>no_full_log</options>
  </rule>
</group>
RULES
chown wazuh:wazuh "$FILE"
chmod 660 "$FILE"

if ! /var/ossec/bin/wazuh-analysisd -t; then
    if [[ $HAD_OLD == yes ]]; then cp "$OLD" "$FILE"; else rm -f "$FILE"; fi
    echo "Wazuh rejected the rule. The old state is back and nothing was restarted." >&2
    exit 1
fi
echo "Rules accepted. Restarting Wazuh, about one minute..."
systemctl restart wazuh-manager
systemctl is-active wazuh-manager
echo RULES-READY
