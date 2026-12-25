#!/usr/bin/env bash
# CNC 411 lab - runs INSIDE linux01 as root. Started by setup-linux01.ps1.
# 1. Creates webadmin, a synthetic administrator with a weak password (the victim).
# 2. Creates blueteam, an account that can only isolate or release this machine.
# Safe to run more than once.
set -euo pipefail
PUBLIC_KEY="${1:?public key missing}"
WAZUH=192.168.88.130
ANALYST=192.168.88.1

[[ $EUID -eq 0 && "$(hostname -s)" == linux01 ]] || { echo "This only runs on linux01, as root." >&2; exit 1; }
command -v nft >/dev/null || { echo "nftables is missing." >&2; exit 1; }
[[ "$PUBLIC_KEY" =~ ^ssh-ed25519\ [A-Za-z0-9+/=]+$ ]] || { echo "Bad public key." >&2; exit 1; }

id webadmin &>/dev/null || useradd -m -s /bin/bash -c "Synthetic lab administrator" webadmin
usermod -aG sudo webadmin
echo 'webadmin:CHANGE-ME-linux' | chpasswd      # fake and weak on purpose

# A system account (number below 1000), so our own actions are not mistaken for a person's.
id blueteam &>/dev/null || useradd --system -m -s /bin/sh -c "Blue Team response" blueteam
usermod -p '*' blueteam                      # no password login

cat > /usr/local/sbin/blueteam-isolate <<SCRIPT
#!/bin/sh
# Only isolate, release and status are accepted.
set -eu
state() { if nft list table inet blueteam >/dev/null 2>&1; then echo isolated; else echo open; fi; }
case "\${1:-}" in
isolate)
    nft -f - <<RULES
table inet blueteam
delete table inet blueteam
table inet blueteam {
    chain incoming {
        type filter hook input priority -10; policy drop;
        iif lo accept
        ip saddr $WAZUH tcp sport { 1514, 1515 } accept
        ip saddr $ANALYST tcp dport 22 accept
    }
    chain outgoing {
        type filter hook output priority -10; policy drop;
        oif lo accept
        ip daddr $WAZUH tcp dport { 1514, 1515 } accept
        ip daddr $ANALYST tcp sport 22 accept
    }
    chain passing { type filter hook forward priority -10; policy drop; }
}
RULES
    ;;
release)
    rm -f /etc/cron.d/lab-persistence        # the harmless job left by our own attack script
    if nft list table inet blueteam >/dev/null 2>&1; then nft delete table inet blueteam; fi
    ;;
status) ;;
*) echo "Unknown command." >&2; exit 1 ;;
esac
state
SCRIPT
chown root:root /usr/local/sbin/blueteam-isolate
chmod 755 /usr/local/sbin/blueteam-isolate

cat > /usr/local/bin/blueteam-gate <<'SCRIPT'
#!/bin/sh
# Every SSH login with the Blue Team key ends here, whatever command was asked for.
case "${SSH_ORIGINAL_COMMAND:-}" in
isolate|release|status) exec sudo -n /usr/local/sbin/blueteam-isolate "$SSH_ORIGINAL_COMMAND" ;;
*) echo "Only isolate, release and status are allowed." >&2; exit 1 ;;
esac
SCRIPT
chmod 755 /usr/local/bin/blueteam-gate

RULE="$(mktemp)"
echo 'blueteam ALL=(root) NOPASSWD: /usr/local/sbin/blueteam-isolate isolate, /usr/local/sbin/blueteam-isolate release, /usr/local/sbin/blueteam-isolate status' > "$RULE"
visudo -cf "$RULE" >/dev/null
install -m 440 -o root -g root "$RULE" /etc/sudoers.d/blueteam
rm -f "$RULE"

HOME_DIR="$(getent passwd blueteam | cut -d: -f6)"
install -d -m 755 -o root -g root "$HOME_DIR/.ssh"
echo "restrict,from=\"$ANALYST\",command=\"/usr/local/bin/blueteam-gate\" $PUBLIC_KEY blueteam" > "$HOME_DIR/.ssh/authorized_keys"
chmod 644 "$HOME_DIR/.ssh/authorized_keys"

echo "Password logins over SSH: $(sshd -T | awk '/^passwordauthentication/ {print $2}')"
echo "Audit rules for cron    : $(auditctl -l | grep -c cron || true)"
echo "Wazuh agent             : $(systemctl is-active wazuh-agent)"
echo "Isolation state         : $(/usr/local/sbin/blueteam-isolate status)"
echo LINUX01-READY
