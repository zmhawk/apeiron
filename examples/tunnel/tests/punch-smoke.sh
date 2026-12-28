#!/bin/sh
# Run inside a fresh Linux network + mount namespace with isolated /run/netns.
set -eu
test "$(id -u)" = 0
test "$(ip -o link show | wc -l | tr -d ' ')" = 1
test -z "$(ip netns list)"
bin=${QTCP_BIN:?set QTCP_BIN to the qtcp_tunnel binary}
test -x "$bin"
mode=${1:-direct}
case "$mode" in direct|direct-delayed|blocked|wrong-pin) ;; *) exit 2;; esac
d=$(mktemp -d)
pa= pb= pc= ps= pt=
cleanup() {
 for p in "$pa" "$pb" "$pc" "$ps" "$pt"; do [ -z "$p" ] || kill -TERM "$p" 2>/dev/null || true; done
 for p in "$pa" "$pb" "$pc" "$ps" "$pt"; do [ -z "$p" ] || wait "$p" 2>/dev/null || true; done
 for f in "$d"/*.log; do [ ! -f "$f" ] || { echo "==== $f"; tail -30 "$f"; }; done
 for ns in A B RA RB C; do ip netns del "$ns" || true; done
 ip link del wan || true
 rm -rf "$d"
}
trap cleanup EXIT
for ns in A B RA RB C; do ip netns add "$ns"; ip -n "$ns" link set lo up; done
ip link add wan type bridge; ip link set wan up
wanlink() {
 ns=$1; addr=$2
 ip link add "w$ns" type veth peer name "e$ns"
 ip link set "e$ns" netns "$ns"
 ip link set "w$ns" master wan; ip link set "w$ns" up
 ip -n "$ns" link set "e$ns" name wan0
 ip -n "$ns" link set wan0 up; ip -n "$ns" addr add "$addr" dev wan0
}
wanlink RA 198.51.100.11/24; wanlink RB 198.51.100.12/24; wanlink C 198.51.100.1/24
lanlink() {
 ns=$1; rt=$2; subnet=$3; wanip=$4
 ip link add "l$ns" type veth peer name "l$rt"
 ip link set "l$ns" netns "$ns"; ip link set "l$rt" netns "$rt"
 ip -n "$ns" link set "l$ns" name eth0; ip -n "$rt" link set "l$rt" name lan0
 ip -n "$ns" link set eth0 up; ip -n "$rt" link set lan0 up
 ip -n "$ns" addr add "$subnet.2/24" dev eth0; ip -n "$rt" addr add "$subnet.1/24" dev lan0
 ip -n "$ns" route add default via "$subnet.1"
 ip netns exec "$rt" sysctl -q -w net.ipv4.ip_forward=1
 ip netns exec "$rt" iptables -P INPUT DROP
 ip netns exec "$rt" iptables -P FORWARD DROP
 ip netns exec "$rt" iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
 if [ "$mode" = blocked ]; then
  case "$rt" in RA) other=198.51.100.12;; RB) other=198.51.100.11;; esac
  ip netns exec "$rt" iptables -A FORWARD -i lan0 -o wan0 -d "$other" -p tcp -j DROP
 fi
 ip netns exec "$rt" iptables -A FORWARD -i lan0 -o wan0 -j ACCEPT
 ip netns exec "$rt" iptables -A FORWARD -i wan0 -o lan0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
 ip netns exec "$rt" iptables -t nat -A POSTROUTING -o wan0 -s "$subnet.0/24" -j SNAT --to-source "$wanip"
}
lanlink A RA 192.168.101 198.51.100.11; lanlink B RB 192.168.102 198.51.100.12
if [ "$mode" = direct-delayed ]; then
 ip netns exec RA tc qdisc add dev wan0 root netem delay 120ms 5ms
 ip netns exec RB tc qdisc add dev wan0 root netem delay 20ms 2ms
fi
# No DNAT, port forwarding, or public listener on either endpoint.
a=$("$bin" keygen "$d/A.key")
b=$("$bin" keygen "$d/B.key")
c=$("$bin" keygen "$d/C.key")
wrong=$("$bin" keygen "$d/wrong.key")
fec=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
cat > "$d/C.toml" <<EOF
listen = "198.51.100.1:41000"
key = "C.key"
dial_fingerprint = "$a"
accept_fingerprint = "$b"
EOF
cat > "$d/A.toml" <<EOF
role = "dial"
coordinator = "198.51.100.1:41000"
coordinator_fingerprint = "$c"
peer_fingerprint = "$b"
key = "A.key"
listen = "127.0.0.1:18080"
[tuning]
fec_key = "$fec"
EOF
pin=$a
if [ "$mode" = wrong-pin ]; then pin=$wrong; fi
cat > "$d/B.toml" <<EOF
role = "accept"
coordinator = "198.51.100.1:41000"
coordinator_fingerprint = "$c"
peer_fingerprint = "$pin"
key = "B.key"
target = "127.0.0.1:18081"
[tuning]
fec_key = "$fec"
EOF
ip netns exec C "$bin" punch-coordinator "$d/C.toml" >"$d/C.log" 2>&1 & pc=$!
for i in $(seq 1 10); do grep -q 'coordinator listening' "$d/C.log" && break; sleep 1; done
grep -q 'coordinator listening' "$d/C.log"
ip netns exec B python3 -u - >"$d/backend.log" 2>&1 <<'PY' & ps=$!
import socket,hashlib
with socket.socket() as server:
 server.bind(('127.0.0.1',18081));server.listen();server.settimeout(50)
 print('backend ready')
 conn,_=server.accept()
 print('backend accepted')
 with conn:
  conn.settimeout(30)
  data=bytearray()
  while chunk:=conn.recv(65536):data.extend(chunk)
  print('backend SHA256',hashlib.sha256(data).hexdigest())
  conn.sendall(data)
  conn.shutdown(socket.SHUT_WR)
PY
for i in $(seq 1 10); do grep -q 'backend ready' "$d/backend.log" && break; sleep 1; done
grep -q 'backend ready' "$d/backend.log"
ip netns exec B "$bin" punch "$d/B.toml" >"$d/B.log" 2>&1 & pb=$!
ip netns exec A "$bin" punch "$d/A.toml" >"$d/A.log" 2>&1 & pa=$!
for i in $(seq 1 10); do grep -q 'forward listening' "$d/A.log" && break; sleep 1; done
grep -q 'forward listening' "$d/A.log"
ip netns exec A python3 -u - "$d" "$mode" >"$d/client.log" 2>&1 <<'PY' & pt=$!
import socket,os,sys,hashlib,pathlib,time
d=pathlib.Path(sys.argv[1]); mode=sys.argv[2]
with socket.create_connection(('127.0.0.1',18080),5) as conn:
 conn.settimeout(40)
 if not mode.startswith('direct'):
  try:
   if conn.recv(1): raise RuntimeError('unexpected data')
  except (ConnectionResetError,BrokenPipeError):pass
  print('denied connection closed')
  sys.exit(0)
 deadline=time.monotonic()+25
 while not (d/'coordinator.finished').exists():
  assert time.monotonic()<deadline,'coordinator did not finish'
  time.sleep(.05)
 data=os.urandom(4*1024*1024)
 conn.sendall(data);conn.shutdown(socket.SHUT_WR)
 result=bytearray()
 while chunk:=conn.recv(65536):result.extend(chunk)
 assert data==result, f'payload differs: {len(result)}'
 print('direct transfer after coordinator exit SHA256',hashlib.sha256(result).hexdigest())
PY
if [ "$mode" = direct ] || [ "$mode" = direct-delayed ]; then
 wait "$pc"; pc=
 grep -q 'coordinator finished' "$d/C.log"
 # Ensure no data-plane fallback is possible, even if future code changes.
 for rt in RA RB; do
  ip netns exec "$rt" iptables -I FORWARD 1 -d 198.51.100.1 -j DROP
  ip netns exec "$rt" iptables -I FORWARD 1 -s 198.51.100.1 -j DROP
 done
 touch "$d/coordinator.finished"
 wait "$pt"; pt=
 wait "$ps"; ps=
 wait "$pa"; pa=
 wait "$pb"; pb=
 grep -q 'direct transfer after coordinator exit SHA256' "$d/client.log"
 echo "DIRECT PUNCH PASS"
else
 if wait "$pa"; then echo "unexpected dial success"; exit 1; fi; pa=
 if wait "$pb"; then echo "unexpected accept success"; exit 1; fi; pb=
 if wait "$pc"; then echo "unexpected coordinator success"; exit 1; fi; pc=
 wait "$pt"; pt=
 ! grep -q 'backend accepted' "$d/backend.log"
 ! grep -q 'direct authenticated' "$d/A.log" "$d/B.log"
 echo "NEGATIVE $mode PASS"
fi
for ns in A B; do
 ! ip netns exec "$ns" iptables-save | grep -q 'qtcp-punch'
done
