#!/usr/bin/env bash
# CNC 411 lab - runs INSIDE linux01 as root. Started by setup-route.ps1.
# Tells linux01 to answer the attacker network through the firewall. Safe to run more than once.
# If linux01 loses its own address, the old settings come back by themselves.
set -euo pipefail
trap '' HUP                                  # keep going if the SSH connection drops
[[ $EUID -eq 0 && "$(hostname -s)" == linux01 ]] || { echo "This only runs on linux01, as root." >&2; exit 1; }
FILE=/etc/netplan/90-lab-firewall.yaml
rm -f "$FILE"
# "lab" is the name that the installer gave this network card, see ubuntu-seed/user-data.
[[ "$(netplan get network.ethernets.lab)" == *192.168.88.20* ]] || { echo "No card called lab in netplan." >&2; exit 1; }

undo() { rm -f "$FILE"; netplan apply || true; echo "Did not work. The old settings are back." >&2; exit 1; }

cat > "$FILE" <<'YAML'
network:
  version: 2
  ethernets:
    lab:
      routes:
        - to: 192.168.116.0/24
          via: 192.168.88.5
YAML
chmod 600 "$FILE"
netplan generate || undo
netplan apply || undo
sleep 4
ip -4 addr show ens33 | grep -q '192.168.88.20/24' || undo
ip route get 192.168.116.128 | grep -q 'via 192.168.88.5' || undo
ip route get 192.168.116.128 | head -1
echo ROUTE-READY
