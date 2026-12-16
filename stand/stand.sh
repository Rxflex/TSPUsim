#!/usr/bin/env bash
# TSPUsim public stand: a WireGuard server whose peers' traffic passes the
# model (NFQUEUE) before NAT to the internet, plus the web view.
#
# Usage: sudo stand/stand.sh up --wan IFACE --endpoint HOST | add NAME | remove NAME
#                            | list | run [profile] [tspusim args...] | down
#
# Peers get addresses in 100.64.1.0/24, inside the subscriber range every
# shipped profile uses, so any profile works unchanged. STAND_IFACE,
# STAND_NET, STAND_PORT, STAND_QUEUE and STAND_WEB_PORT run a second stand
# with another profile beside the first.
set -euo pipefail

DIR="${STAND_DIR:-/etc/tspusim-stand}"
IFACE="${STAND_IFACE:-wg0}"
NET="${STAND_NET:-100.64.1}"
PORT="${STAND_PORT:-51820}"
WEB_PORT="${STAND_WEB_PORT:-8080}"
QUEUE="${STAND_QUEUE:-1}"
CHAIN="TSPU-$IFACE"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

die() { echo "$*" >&2; exit 1; }
need() { command -v "$1" >/dev/null || die "missing $1"; }

# Own chains in each table, so `down` removes exactly what `up` added.
chains() { # add|del
  local op="$1"
  if [ "$op" = add ]; then
    iptables -t mangle -N "$CHAIN" && iptables -t mangle -I FORWARD -j "$CHAIN"
    iptables -N "$CHAIN-FWD" && iptables -I FORWARD -j "$CHAIN-FWD"
    iptables -N "$CHAIN-IN" && iptables -I INPUT -j "$CHAIN-IN"
    iptables -t nat -N "$CHAIN" && iptables -t nat -I POSTROUTING -j "$CHAIN"
  else
    iptables -t mangle -D FORWARD -j "$CHAIN" 2>/dev/null || true
    iptables -D FORWARD -j "$CHAIN-FWD" 2>/dev/null || true
    iptables -D INPUT -j "$CHAIN-IN" 2>/dev/null || true
    iptables -t nat -D POSTROUTING -j "$CHAIN" 2>/dev/null || true
    for t in "mangle $CHAIN" "filter $CHAIN-FWD" "filter $CHAIN-IN" "nat $CHAIN"; do
      set -- $t
      iptables -t "$1" -F "$2" 2>/dev/null || true
      iptables -t "$1" -X "$2" 2>/dev/null || true
    done
  fi
}

up() {
  local wan="" endpoint=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --wan) wan="$2"; shift 2 ;;
      --endpoint) endpoint="$2"; shift 2 ;;
      *) die "unknown option $1" ;;
    esac
  done
  [ -n "$wan" ] && [ -n "$endpoint" ] || die "usage: stand.sh up --wan IFACE --endpoint HOST"
  need wg; need iptables
  mkdir -p "$DIR/peers" && chmod 700 "$DIR"
  [ -f "$DIR/server.key" ] || (umask 077; wg genkey > "$DIR/server.key")
  wg pubkey < "$DIR/server.key" > "$DIR/server.pub"
  echo "$endpoint:$PORT" > "$DIR/endpoint"
  # Kernel WireGuard if present, else the userspace implementation.
  ip link add "$IFACE" type wireguard 2>/dev/null || { need wireguard-go; wireguard-go "$IFACE"; }
  wg set "$IFACE" private-key "$DIR/server.key" listen-port "$PORT"
  ip addr add "$NET.1/24" dev "$IFACE"
  ip link set "$IFACE" up
  for f in "$DIR"/peers/*.pub; do
    [ -e "$f" ] || continue
    wg set "$IFACE" peer "$(cat "$f")" allowed-ips "$(cat "${f%.pub}.ip")/32"
  done
  sysctl -qw net.ipv4.ip_forward=1
  chains add
  # Every forwarded packet of a peer goes through the model; with no model
  # running, --queue-bypass lets it through.
  iptables -t mangle -A "$CHAIN" -i "$IFACE" -j NFQUEUE --queue-num "$QUEUE" --queue-bypass
  iptables -t mangle -A "$CHAIN" -o "$IFACE" -j NFQUEUE --queue-num "$QUEUE" --queue-bypass
  # No mail, no peer-to-peer inside the stand, nothing of the host but the
  # web view and ping.
  iptables -A "$CHAIN-FWD" -i "$IFACE" -p tcp --dport 25 -j REJECT
  iptables -A "$CHAIN-FWD" -i "$IFACE" -o "$IFACE" -j DROP
  iptables -A "$CHAIN-IN" -i "$IFACE" -p tcp --dport "$WEB_PORT" -j ACCEPT
  iptables -A "$CHAIN-IN" -i "$IFACE" -p icmp -j ACCEPT
  iptables -A "$CHAIN-IN" -i "$IFACE" -j DROP
  iptables -t nat -A "$CHAIN" -s "$NET.0/24" -o "$wan" -j MASQUERADE
  echo "stand is up on $endpoint:$PORT. next: sudo stand/stand.sh add NAME"
}

add() {
  local name="${1:?usage: stand.sh add NAME}"
  [[ "$name" =~ ^[A-Za-z0-9_-]+$ ]] || die "name: letters, digits, - and _ only"
  [ -f "$DIR/server.pub" ] || die "run stand.sh up first"
  [ -e "$DIR/peers/$name.pub" ] && die "peer $name exists"
  local n ip=""
  for n in $(seq 2 254); do
    grep -qx "$NET.$n" "$DIR"/peers/*.ip 2>/dev/null || { ip="$NET.$n"; break; }
  done
  [ -n "$ip" ] || die "no free address"
  local key; key="$(wg genkey)"
  echo "$key" | wg pubkey > "$DIR/peers/$name.pub"
  echo "$ip" > "$DIR/peers/$name.ip"
  wg set "$IFACE" peer "$(cat "$DIR/peers/$name.pub")" allowed-ips "$ip/32"
  # The private key is printed once and not kept.
  cat <<CONF
[Interface]
PrivateKey = $key
Address = $ip/32
DNS = 1.1.1.1

[Peer]
PublicKey = $(cat "$DIR/server.pub")
Endpoint = $(cat "$DIR/endpoint")
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
CONF
  echo "# web view: http://$NET.1:$WEB_PORT/" >&2
}

remove() {
  local name="${1:?usage: stand.sh remove NAME}"
  [ -f "$DIR/peers/$name.pub" ] || die "no peer $name"
  wg set "$IFACE" peer "$(cat "$DIR/peers/$name.pub")" remove
  rm -f "$DIR/peers/$name.pub" "$DIR/peers/$name.ip"
}

list() {
  for f in "$DIR"/peers/*.ip; do
    [ -e "$f" ] || continue
    echo "$(basename "${f%.ip}") $(cat "$f")"
  done
}

run() {
  local profile="${1:-$ROOT/profiles/tspu-2022.toml}"
  shift || true
  local bin="$ROOT/target/release/tspusim"
  [ -x "$bin" ] || die "build first: cargo build --release"
  exec "$bin" inline --queue "$QUEUE" --profile "$profile" --web "$NET.1:$WEB_PORT" "$@"
}

down() {
  chains del
  ip link del "$IFACE" 2>/dev/null || true
  echo "stand is down; peers stay in $DIR"
}

case "${1:-}" in
  up) shift; up "$@" ;;
  add) shift; add "$@" ;;
  remove) shift; remove "$@" ;;
  list) list ;;
  run) shift; run "$@" ;;
  down) down ;;
  *) sed -n '2,9p' "$0"; exit 1 ;;
esac
