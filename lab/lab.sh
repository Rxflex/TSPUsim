#!/usr/bin/env bash
# TSPUsim lab: three network namespaces on one Linux host.
#
#   tspu-client (100.64.0.2)  --  tspu-box (NFQUEUE -> tspusim)  --  tspu-net (198.51.100.7, .66; 203.0.113.66)
#
# Usage: sudo lab/lab.sh up | run [profile] [--clock HH:MM] | client <cmd...> | net <cmd...> | ctl <command> | capture FILE | down
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STATE="${TMPDIR:-/tmp}/tspusim-lab"
QUEUE=0

ns() { ip netns exec "$@"; }

no_offload() { # the model must see packets as they are on the wire
  ns "$1" ethtool -K "$2" tso off gso off gro off tx off rx off >/dev/null 2>&1 || true
}

up() {
  mkdir -p "$STATE"
  for n in tspu-client tspu-box tspu-net; do ip netns add "$n"; ns "$n" ip link set lo up; done
  ip link add c0 netns tspu-client type veth peer name box-c netns tspu-box
  ip link add n0 netns tspu-net type veth peer name box-n netns tspu-box

  ns tspu-client ip addr add 100.64.0.2/24 dev c0
  ns tspu-client ip link set c0 up
  ns tspu-client ip route add default via 100.64.0.1

  ns tspu-box ip addr add 100.64.0.1/24 dev box-c
  ns tspu-box ip addr add 198.51.100.1/24 dev box-n
  ns tspu-box ip link set box-c up
  ns tspu-box ip link set box-n up
  ns tspu-box ip route add 203.0.113.0/24 via 198.51.100.7
  ns tspu-box sysctl -qw net.ipv4.ip_forward=1
  # Queue before routing, as a device one hop upstream would see packets:
  # a TTL-1 fake reaches the model, then expires at the routing step.
  # --queue-bypass: with no simulator attached, traffic flows untouched.
  for dev in box-c box-n; do
    ns tspu-box iptables -t mangle -A PREROUTING -i "$dev" -j NFQUEUE --queue-num "$QUEUE" --queue-bypass
  done

  ns tspu-net ip addr add 198.51.100.7/24 dev n0
  ns tspu-net ip addr add 198.51.100.66/32 dev n0
  ns tspu-net ip addr add 203.0.113.66/32 dev n0
  ns tspu-net ip link set n0 up
  ns tspu-net ip route add default via 198.51.100.1

  for pair in "tspu-client c0" "tspu-box box-c" "tspu-box box-n" "tspu-net n0"; do no_offload $pair; done
  servers
  echo "lab is up. next: sudo lab/lab.sh run profiles/tspu-2022.toml"
}

servers() {
  openssl req -x509 -newkey rsa:2048 -nodes -subj "/CN=lab" -days 30 \
    -keyout "$STATE/key.pem" -out "$STATE/cert.pem" >/dev/null 2>&1
  head -c 65536 /dev/urandom > "$STATE/blob.bin"
  # HTTPS on 443 answers any SNI; HTTP on 80; both serve a 64 KiB blob.bin.
  ns tspu-net python3 -I "$ROOT/lab/server.py" "$STATE" "$STATE/cert.pem" "$STATE/key.pem" \
    >"$STATE/server.log" 2>&1 &
  echo $! > "$STATE/server.pid"
}

run() {
  local profile="${1:-$ROOT/profiles/tspu-2022.toml}"
  shift || true # the rest goes to tspusim inline, e.g. --clock 10:59
  local bin="$ROOT/target/release/tspusim"
  # Rebuild when cargo is at hand, so the lab never runs a stale binary.
  if command -v cargo >/dev/null; then (cd "$ROOT" && cargo build --release -q); fi
  [ -x "$bin" ] || { echo "build first: cargo build --release" >&2; exit 1; }
  exec ip netns exec tspu-box "$bin" inline --queue "$QUEUE" --profile "$profile" \
    --control "$STATE/control.sock" "$@"
}

capture() { # raw traffic between client and box, for `tspusim analyze`
  exec ip netns exec tspu-client tcpdump -i c0 -U -w "$1" not arp
}

down() {
  for f in "$STATE"/*.pid; do [ -f "$f" ] && kill "$(cat "$f")" 2>/dev/null || true; done
  for n in tspu-client tspu-box tspu-net; do ip netns pids "$n" 2>/dev/null | xargs -r kill 2>/dev/null || true; ip netns del "$n" 2>/dev/null || true; done
  rm -rf "$STATE"
  echo "lab is down"
}

case "${1:-}" in
  up) up ;;
  run) shift; run "$@" ;;
  # Proxy variables from the host would send lab traffic around the box.
  client) shift; exec ip netns exec tspu-client env -u http_proxy -u https_proxy -u HTTP_PROXY \
    -u HTTPS_PROXY -u ALL_PROXY -u all_proxy "$@" ;;
  # Run a command on the internet side, e.g. a client of a subscriber's server.
  net) shift; exec ip netns exec tspu-net env -u http_proxy -u https_proxy -u HTTP_PROXY \
    -u HTTPS_PROXY -u ALL_PROXY -u all_proxy "$@" ;;
  capture) shift; capture "$1" ;;
  # Link commands for the running box: link-down | restore | degrade LOSS
  ctl) shift; python3 -c 'import socket,sys; socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM).sendto(" ".join(sys.argv[2:]).encode(), sys.argv[1])' \
    "$STATE/control.sock" "$@" ;;
  down) down ;;
  *) sed -n '2,7p' "$0"; exit 1 ;;
esac
