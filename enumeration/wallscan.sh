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
  if [ "${EUID:-$(id -u)}" -ne 0 ]; then
    echo "[!] Please run this script as root (or via sudo)."
    exit 1
  fi
}

# Run this for every discovered IP address
scan_host() {
  local IP="$1"
  local ROOT_DIR="$2"

  echo "[*] Scanning host: $IP"
  local HOST_DIR="$ROOT_DIR/$IP"
  local TCP_DIR="$HOST_DIR/tcp"
  local UDP_DIR="$HOST_DIR/udp"
  mkdir -p "$TCP_DIR" "$UDP_DIR"

  local MASSCAN_OUT="$HOST_DIR/masscan_output.gnmap"
  local PORTS_WITH_PROTO="$HOST_DIR/ports_with_proto.txt"
  local TCP_PORTS="$TCP_DIR/open_tcp_ports.txt"
  local UDP_PORTS="$UDP_DIR/open_udp_ports.txt"

  # Run masscan and capture open ports
  echo "[*] Running masscan (tcp+udp) on $IP at rate $RATE ..."
  masscan "$IP" -p0-65535,U:0-65535 --rate "$RATE" --ping \
    | tee "$MASSCAN_OUT" \
    | awk '/Discovered open port/ {
        split($4, a, "/");
        if (a[1] != "0") print a[1] "/" a[2];
      }' > "$PORTS_WITH_PROTO"

  grep '/tcp$' "$PORTS_WITH_PROTO" \
    | sed 's#/tcp$##' \
    | sort -n -u > "$TCP_PORTS" || :
  grep '/udp$' "$PORTS_WITH_PROTO" \
    | sed 's#/udp$##' \
    | sort -n -u > "$UDP_PORTS" || :

  echo "[*] TCP ports for $IP -> $TCP_PORTS"
  echo "[*] UDP ports for $IP -> $UDP_PORTS"

  # Nmap TCP ports
  if [ -s "$TCP_PORTS" ]; then
    local tcp_csv
    tcp_csv=$(paste -sd, "$TCP_PORTS")
    local NMAP_TCP_BASE="$TCP_DIR/nmap_tcp"
    echo "[*] Running nmap TCP verify on $IP ports: $tcp_csv"
    nmap -Pn -sS -sV -sC -O -T4 -p"$tcp_csv" "$IP" -oA "$NMAP_TCP_BASE"
    echo "[*] Nmap TCP output saved to ${NMAP_TCP_BASE}.*"
  else
    echo "[*] No TCP ports to nmap for $IP, skipping TCP nmap."
  fi

  # Nmap UDP ports
  if [ -s "$UDP_PORTS" ]; then
    local udp_csv
    udp_csv=$(paste -sd, "$UDP_PORTS")
    local NMAP_UDP_BASE="$UDP_DIR/nmap_udp"
    echo "[*] Running nmap UDP verify on $IP ports: $udp_csv"
    nmap -Pn -sU -sV -sC -T4 -p"$udp_csv" "$IP" -oA "$NMAP_UDP_BASE"
    echo "[*] Nmap UDP output saved to ${NMAP_UDP_BASE}.*"
  else
    echo "[*] No UDP ports to nmap for $IP, skipping UDP nmap."
  fi
}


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

echo "[*] Running Masscan host-discovery on network ..."
masscan "$NETWORK" --ping --rate "$RATE" -oG - |
  grep -oE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' |
  sort -u >"$LIVE_LIST"

echo "[*] Hosts discovered:"
cat "$LIVE_LIST"

if [ ! -s "$LIVE_LIST" ]; then
  echo "[!] No live hosts found – exiting."
  exit 0
fi

echo "[*] Beginning per-host scans..."
while read -r IP; do
  scan_host "$IP" "$ROOT_DIR"
done <"$LIVE_LIST"

echo "[*] All scans done! See results in $ROOT_DIR"
exit 0
