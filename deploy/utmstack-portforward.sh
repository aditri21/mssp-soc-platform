#!/usr/bin/env bash
# ============================================================================
#  Reach an ON-PREM / LOCAL UTMStack from this SOC host via IP:PORT FORWARDING.
#  Use ONE of the options below depending on your network topology.
# ============================================================================
set -euo pipefail
UTM_LAN_IP="${1:-10.10.0.5}"     # UTMStack private IP
UTM_PORT="${2:-9090}"            # UTMStack HTTPS port
LOCAL_PORT="${3:-9090}"          # local port to expose on this host

echo "Option A) SSH reverse/local tunnel (recommended, encrypted):"
echo "  ssh -N -L 0.0.0.0:${LOCAL_PORT}:${UTM_LAN_IP}:${UTM_PORT} user@utmstack-gateway"
echo "  -> then set UTMSTACK_BASE_URL=https://127.0.0.1:${LOCAL_PORT}"
echo
echo "Option B) iptables DNAT port-forward (same L2/L3 reachability):"
echo "  sysctl -w net.ipv4.ip_forward=1"
echo "  iptables -t nat -A PREROUTING -p tcp --dport ${LOCAL_PORT} -j DNAT --to-destination ${UTM_LAN_IP}:${UTM_PORT}"
echo "  iptables -t nat -A POSTROUTING -p tcp -d ${UTM_LAN_IP} --dport ${UTM_PORT} -j MASQUERADE"
echo "  -> then set UTMSTACK_BASE_URL=https://<this-host-ip>:${LOCAL_PORT}"
echo
echo "Option C) socat quick forward:"
echo "  socat TCP-LISTEN:${LOCAL_PORT},fork,reuseaddr TCP:${UTM_LAN_IP}:${UTM_PORT}"
