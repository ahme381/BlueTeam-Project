#!/usr/bin/env bash
# CNC 411 lab - runs INSIDE linux01 as root. Started by setup-sensors.ps1.
# Turns on the two network sensors: arpwatch (ARP changes) and DNS logging in Suricata.
# Safe to run more than once.
set -euo pipefail
CARD=ens33
CONFIG=/etc/suricata/suricata.yaml
[[ $EUID -eq 0 && "$(hostname -s)" == linux01 ]] || { echo "This only runs on linux01, as root." >&2; exit 1; }

# Suricata: write network card addresses in its events, so ARP attackers can be named.
if ! grep -qE '^\s+ethernet:\s*yes' "$CONFIG"; then
    BACKUP="$(mktemp)"
    cp "$CONFIG" "$BACKUP"
    sed -i -E '/^\s+ethernet:\s*no/d' "$CONFIG"
    sed -i -E '0,/^  - eve-log:\s*$/s//  - eve-log:\n      ethernet: yes/' "$CONFIG"
    if ! grep -qE '^      ethernet: yes' "$CONFIG" || ! suricata -T -c "$CONFIG" >/tmp/suricata-test.log 2>&1; then
        cp "$BACKUP" "$CONFIG"
        tail -5 /tmp/suricata-test.log >&2 || true
        echo "Suricata rejected the change. The old settings are back." >&2
        exit 1
    fi
    systemctl restart suricata
fi

systemctl enable --now "arpwatch@$CARD" >/dev/null 2>&1 || systemctl enable --now arpwatch
sleep 3
for last in 10 128 130 1; do ping -c 2 -W 1 "192.168.88.$last" >/dev/null 2>&1 || true; done
sleep 2

echo "Suricata        : $(systemctl is-active suricata)"
echo "DNS in Suricata : $(suricata --dump-config 2>/dev/null | grep -cE 'eve-log\.types\.[0-9]+ = dns$' || true)"
echo "arpwatch        : $(pgrep -a arpwatch | head -1 || echo 'not running')"
echo "Known machines  :"
journalctl -t arpwatch --no-pager -o cat | grep -E 'new station|flip flop|changed' | tail -8 || true
echo "Can this sensor see traffic between other machines? Waiting up to 10 seconds."
if timeout 10 tcpdump -ni "$CARD" -c 1 'icmp and host 192.168.88.1 and host 192.168.88.10' >/dev/null 2>&1; then
    echo "SEES-OTHERS yes"
else
    echo "SEES-OTHERS no"
fi
echo SENSORS-READY
