#!/usr/bin/env bash
# Configuration & helper functions
usage() {
  cat <<EOF
Usage: sudo $0 <network> [root_dir] [rate]
  <network>   : CIDR notation, e.g., 192.168.1.0/24
  [root_dir]  : Optional output directory (default: scan_results)
  [rate]      : Optional masscan packet rate (default: 500)
EOF
  exit 1
}

check_cmds() {
  local missing=0
  for cmd in masscan nmap; do
    if ! command -v "$cmd" &>/dev/null; then
      echo "[!] Required command '$cmd' not found."
      missing=1
    fi
  done
  [ "$missing" -eq 0 ] || exit 1
}

require_root() {
  if [ "$EUID" -ne 0 ]; then
    echo "[!] Please run this script as root (or via sudo)."
    exit 1
  fi
}

scan_host() {
  local IP="$1"
  local ROOT_DIR="$2"

  echo "[*] Scanning host: $IP"
  local HOST_DIR="$ROOT_DIR/$IP"
  local TCP_DIR="$HOST_DIR/tcp"
  local UDP_DIR="$HOST_DIR/udp"
  mkdir -p "$TCP_DIR" "$UDP_DIR"

  # TCP Scanning
  local MASSCAN_TCP_OUT="$TCP_DIR/masscan_open_tcp_ports.txt"
  echo "[*] Running Masscan on $IP for TCP ports 1‑65535 at rate $RATE"
  masscan "$IP" -p0-65535 --rate "$RATE" --ping -oG - |
    grep -oE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b:[0-9]+' |
    sed 's/:/ /' |
    sort -u >"$MASSCAN_TCP_OUT"

  if [ ! -s "$MASSCAN_TCP_OUT" ]; then
    echo "[!] No open TCP ports found by Masscan for $IP — skipping detailed Nmap TCP scan."
  else
    # Build port list string for Nmap
    local PORT_LIST
    PORT_LIST=$(awk '{print $2}' "$MASSCAN_TCP_OUT" | tr '\n' ,)
    PORT_LIST=${PORT_LIST%,} # remove trailing comma

    echo "[*] Nmap detailed scan on $IP ports: $PORT_LIST"
    local NMAP_TCP_BASE="$TCP_DIR/nmap_tcp_detailed"
    nmap -sT -Pn -n -T4 -sC -sV -O -p"$PORT_LIST" "$IP" -oA "$NMAP_TCP_BASE"
  fi

  # UDP Scanning
  local MASSCAN_UDP_OUT="$UDP_DIR/masscan_open_udp_ports.txt"
  echo "[*] Running Masscan on $IP for UDP ports top 100 at rate $RATE"
  masscan "$IP" --top-ports 100 -p U:0-65535 --rate "$RATE" --ping -oG - |
    grep -oE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b:[0-9]+' |
    sed 's/:/ /' |
    sort -u >"$MASSCAN_UDP_OUT"

  if [! -s "$MASSCAN_UDP_OUT"]; then
    echo "[!] No open UDP ports found by Masscan for $IP — skipping detailed Nmap TCP scan."
  else
    local PORT_LIST
    PORT_LIST=$(awk '{print $2}' "$MASSCAN_UDP_OUT" | tr '\n' ,)
    PORT_LIST=${PORT_LIST%,} # remove trailing comma

    echo "[*] Nmap detailed UDP scan on $IP ports: $PORT_LIST"
    local NMAP_TCP_BASE="$TCP_DIR/nmap_tcp_detailed"
    nmap -sU -Pn -n -T4 -sC -sV -O -p"$PORT_LIST" "$IP" -oA "$NMAP_UDP_BASE"

  fi
}

########################################
# Main script
########################################

require_root
check_cmds

NETWORK=${1:-}
[ -n "$NETWORK" ] || usage

ROOT_DIR=${2:-scan_results}
RATE=${3:-1000}

echo "[*] Target network      : $NETWORK"
echo "[*] Output directory     : $ROOT_DIR"
echo "[*] Masscan packet rate  : $RATE pps"

mkdir -p "$ROOT_DIR"

LIVE_LIST="$ROOT_DIR/hosts.txt"

echo "[*] Running Masscan host‑discovery on network ..."
masscan "$NETWORK" --ping --rate "$RATE" -oG - |
  grep -oE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' |
  sort -u >"$LIVE_LIST"

echo "[*] Hosts discovered:"
cat "$LIVE_LIST"

if [ ! -s "$LIVE_LIST" ]; then
  echo "[!] No live hosts found – exiting."
  exit 0
fi

echo "[*] Beginning per‑host scans..."
while read -r IP; do
  scan_host "$IP" "$ROOT_DIR"
done <"$LIVE_LIST"

echo "[*] All scans done! See results in $ROOT_DIR"
exit 0
