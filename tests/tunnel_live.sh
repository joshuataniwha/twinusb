#!/bin/bash
# Live test of tunnel mode. Needs root, Linux, wireguard-go, wireguard-tools, iproute2,
# e2fsprogs and (optionally) faketime. Creates two network namespaces as the two
# sites, two disk images on loop devices as virtual USB sticks, and a real WireGuard
# tunnel between them. Takes about six minutes. Everything is removed on exit.
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
T="python3 $ROOT/twinusb.py"
W=$(mktemp -d /tmp/twinusb-live.XXXXXX); PASSFILE=$W/twinusb.pass

pass=0; fail=0
ok()   { echo "  PASS  $1"; pass=$((pass+1)); }
bad()  { echo "  FAIL  $1"; fail=$((fail+1)); }
check(){ if [ "$1" = "$2" ]; then ok "$3"; else bad "$3 (got '$1', wanted '$2')"; fi; }

cleanup() {
  kill $(jobs -p) 2>/dev/null
  ip netns del siteA 2>/dev/null; ip netns del siteB 2>/dev/null
  pkill -f "wireguard-go wg[AB]" 2>/dev/null
  umount /mnt/stickA /mnt/stickB 2>/dev/null
  losetup -d /dev/loop1 /dev/loop2 2>/dev/null
}
finish() { cleanup; rm -rf "$W"; }
trap finish EXIT
cleanup 2>/dev/null; mkdir -p /mnt/stickA /mnt/stickB

echo "== 1. Virtual USB sticks =="
for s in A B; do
  n=$([ $s = A ] && echo 1 || echo 2)
  dd if=/dev/zero of=$W/stick$s.img bs=1M count=64 status=none
  mkfs.ext4 -q -F $W/stick$s.img
  [ -e /dev/loop$n ] || mknod /dev/loop$n b 7 $n
  losetup /dev/loop$n $W/stick$s.img && mount /dev/loop$n /mnt/stick$s
done
check "$(mount | grep -c '/mnt/stick[AB]')" 2 "two 64 MB virtual sticks mounted as separate disks"

echo "== 2. Two sites joined by a network =="
ip netns add siteA; ip netns add siteB
ip link add vethA type veth peer name vethB
ip link set vethA netns siteA; ip link set vethB netns siteB
ip -n siteA addr add 192.0.2.1/24 dev vethA; ip -n siteB addr add 192.0.2.2/24 dev vethB
for s in A B; do ip -n site$s link set lo up; ip -n site$s link set veth$s up; done
ip netns exec siteA ping -c1 -W2 192.0.2.2 >/dev/null && ok "site A reaches site B over the plain network" || bad "plain network"

echo "== 3. WireGuard tunnel (wireguard-go, no preshared key yet) =="
umask 077
for s in A B; do wg genkey > $W/priv$s; wg pubkey < $W/priv$s > $W/pub$s; done
ip netns exec siteA wireguard-go wgA >/dev/null 2>&1; ip netns exec siteB wireguard-go wgB >/dev/null 2>&1
sleep 1
wg set wgA private-key $W/privA listen-port 51820 peer "$(cat $W/pubB)" endpoint 192.0.2.2:51820 allowed-ips 10.9.0.2/32
wg set wgB private-key $W/privB listen-port 51820 peer "$(cat $W/pubA)" endpoint 192.0.2.1:51820 allowed-ips 10.9.0.1/32
ip -n siteA addr add 10.9.0.1/24 dev wgA; ip -n siteB addr add 10.9.0.2/24 dev wgB
ip -n siteA link set wgA up; ip -n siteB link set wgB up
tping() { ip netns exec siteA ping -c "${1:-3}" -W 2 -i 0.3 10.9.0.2 2>/dev/null | awk -F', ' '/received/{print $2}' | cut -d' ' -f1; }
bounce() { for s in A B; do ip -n site$s link set wg$s down; ip -n site$s link set wg$s up; done; }  # forces a fresh handshake
psk() { wg show wg$1 preshared-keys | awk '{print $2}'; }
check "$(tping)" 3 "tunnel passes traffic before Twin USB keys are added"

hs() { wg show wg$1 latest-handshakes | awk '{print $2}'; }
fresh() {
  wg set wgA peer "$(cat $W/pubB)" remove; wg set wgB peer "$(cat $W/pubA)" remove
  wg set wgA peer "$(cat $W/pubB)" endpoint 192.0.2.2:51820 allowed-ips 10.9.0.2/32
  wg set wgB peer "$(cat $W/pubA)" endpoint 192.0.2.1:51820 allowed-ips 10.9.0.1/32
}
lead_keys()   { grep -o "key [0-9]* active on both" $W/leader.log | awk '{print $2}'; }
follow_keys() { cat $W/follower*.log | grep -o "key [0-9]* active" | awk '{print $2}'; }
last() { tail -1; }
wait_for() { for i in $(seq 1 $(( $2 * 5 ))); do eval "$1" && return 0; sleep 0.2; done; return 1; }
wiped_ok() { python3 - "$1" "$2" <<'E'
import sys
d = open(f"/mnt/stick{sys.argv[1]}/reservoir.bin","rb").read()[4096:]; n = int(sys.argv[2])
sys.exit(0 if all(d[i*32:(i+1)*32] == b"\0"*32 for i in range(n+1)) and d[(n+1)*32:(n+2)*32] != b"\0"*32 else 1)
E
}

echo "== 4. Build a numbered-key tunnel pair onto the virtual sticks =="
$T build /mnt/stickA /mnt/stickB --mode tunnel --size-mb 16 --generate-passphrase > $W/build.log 2>$W/build.err
grep -E "^(keys|mode|passphrase)" $W/build.log | sed 's/^/  /'
grep PASSPHRASE $W/build.log | sed 's/PASSPHRASE   //' > $PASSFILE; chmod 600 $PASSFILE
FP=$(awk '/^fingerprint/{print $2}' $W/build.log)
$T verify /mnt/stickB/reservoir.bin --passphrase-file $PASSFILE --expect $FP | grep -q MATCH && ok "stick B's fingerprint matches the build record" || bad "verify"

echo "== 5. Start the tunnel command at each site (key change every 10 s) =="
fresh; mkdir -p $W/cap; echo pass > $W/mode
ip netns exec siteA python3 $ROOT/tests/relay.py $W/mode $W/cap 192.0.2.2 51821 &
start_follower() { ip netns exec siteB "$@" $T tunnel /mnt/stickB/reservoir.bin wgB "$(cat $W/pubA)" --listen 51821 --passphrase-file $PASSFILE >> $W/follower$FN.log 2>&1 & FPID=$!; }
FN=1; start_follower env
sleep 2
ip netns exec siteA $T tunnel /mnt/stickA/reservoir.bin wgA "$(cat $W/pubB)" --peer-addr 127.0.0.1:6000 --every 10 --passphrase-file $PASSFILE > $W/leader.log 2>&1 &
wait_for '[ -n "$(lead_keys)" ]' 15 && ok "the two sites agreed on key number $(lead_keys | last)" || bad "no key agreed"
K1=$(psk A)
[ -n "$K1" ] && [ "$K1" != "(none)" ] && ok "WireGuard at site A holds a preshared key" || bad "no preshared key"
check "$(psk B)" "$K1" "site B loaded the identical key from its own stick"
check "$(tping)" 3 "a fresh handshake succeeds and traffic flows"

echo "== 6. Keys keep changing by number =="
sleep 32
N=$(lead_keys | wc -l)
[ "$N" -ge 3 ] && ok "$N key changes so far: numbers $(lead_keys | tr '\n' ' ')" || bad "only $N key changes"
check "$(follow_keys | tr '\n' ' ')" "$(lead_keys | tr '\n' ' ')" "the follower took exactly the same numbers in the same order"
[ "$(psk A)" != "$K1" ] && ok "the WireGuard key has changed since the start" || bad "key unchanged"

echo "== 7. A confirmation is lost on the way back =="
BEFORE=$(follow_keys | last); echo drop_ack > $W/mode
wait_for '[ "$(follow_keys | last)" != "$BEFORE" ]' 14; M=$(follow_keys | last)
[ "$(lead_keys | last)" != "$M" ] && ok "follower moved to key $M; leader, hearing nothing, is still on key $(lead_keys | last)" || bad "leader moved without a confirmation"
check "$(tping)" 3 "traffic continues on the existing session meanwhile"
echo pass > $W/mode
wait_for '[ "$(lead_keys | last)" = "$M" ]' 8 && ok "leader retried, got the confirmation, and is now on key $M too (no key wasted)" || bad "leader did not recover key $M"
check "$(psk A)" "$(psk B)" "both sites hold the identical key again"

echo "== 8. The control channel is cut for 30 seconds =="
B0=$(lead_keys | last); echo drop_all > $W/mode; sleep 30
grep -q "giving up" $W/leader.log && ok "leader gave up on unconfirmed keys instead of using them" || bad "leader never gave up"
check "$(tping)" 3 "traffic continued throughout on the last agreed key"
echo pass > $W/mode
wait_for '[ "$(lead_keys | last)" != "$B0" ] && [ "$(lead_keys | last)" = "$(follow_keys | last)" ]' 25
B1=$(lead_keys | last)
[ "$B1" -gt $((B0 + 1)) ] && ok "channel restored: both sites jumped from key $B0 to key $B1, skipping the abandoned ones" || bad "resync (from $B0 to $B1)"
check "$(psk A)" "$(psk B)" "both sites hold the identical key"

echo "== 9. Forged and replayed control messages =="
CUR=$(follow_keys | last); FORGED=$((CUR + 500))
ip netns exec siteA python3 - "$FORGED" $W <<'E'
import os, socket, struct, sys
pair = open("/mnt/stickA/reservoir.bin","rb").read(64)[12:28]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.sendto(struct.pack("<8sB16sQ12s", b"TWINTUN1", 1, pair, int(sys.argv[1]), os.urandom(12)) + os.urandom(32), ("192.0.2.2", 51821))
s.sendto(open(sys.argv[2] + "/cap/propose_0000.bin","rb").read(), ("192.0.2.2", 51821))   # a genuine, old proposal
E
sleep 1
follow_keys | grep -qx "$FORGED" && bad "forged key number was accepted" || ok "a forged proposal for key $FORGED is ignored"
python3 -c "
import sys; d=open('/mnt/stickB/reservoir.bin','rb').read()[4096:]; i=$FORGED; sys.exit(0 if d[i*32:(i+1)*32]!=b'\0'*32 else 1)" && ok "and it did not burn that key on the stick" || bad "forged message burned a key"
check "$(follow_keys | grep -cx "$(follow_keys | head -1)")" 1 "a replayed genuine proposal for the first key is ignored"

echo "== 10. Site B's clock is set three days ahead =="
if which faketime >/dev/null; then
  kill $FPID; sleep 1; FN=2
  start_follower env DONT_FAKE_MONOTONIC=1 faketime -f '+3d'
  SKEW=$(ip netns exec siteB env DONT_FAKE_MONOTONIC=1 faketime -f '+3d' date +%s); echo "  site A clock: $(date '+%b %d %H:%M')   site B clock: $(date -d @$SKEW '+%b %d %H:%M')"
  C0=$(lead_keys | last)
  wait_for '[ "$(lead_keys | last)" -gt "$C0" ] && [ "$(lead_keys | last)" = "$(tail -3 $W/follower2.log | grep -o "key [0-9]* active" | tail -1 | cut -d" " -f2)" ]' 40 \
    && ok "keys keep changing in step (now key $(lead_keys | last)) with the clocks 3 days apart" || bad "rotation stopped with skewed clock"
  check "$(psk A)" "$(psk B)" "both sites hold the identical key"
  fresh; wait_for '[ "$(psk A)" != "(none)" ] && [ "$(psk A)" = "$(psk B)" ]' 25
  check "$(tping)" 3 "a brand-new handshake succeeds across the clock difference"
else echo "  SKIPPED (faketime not available)"; fi

echo "== 11. Two and a half minutes of traffic while keys change every 10 s =="
S0=$(lead_keys | wc -l)
ip netns exec siteA ping -c 150 -i 1 -W 2 10.9.0.2 > $W/long.log 2>&1
RX=$(awk -F', ' '/received/{print $2}' $W/long.log | cut -d' ' -f1)
echo "  pings answered: $RX of 150, across $(( $(lead_keys | wc -l) - S0 )) key changes"
[ "${RX:-0}" -ge 148 ] && ok "tunnel stayed up through key changes and WireGuard's own re-handshake" || bad "packet loss"
echo "  last handshake: $(( $(date +%s) - $(hs A) )) s ago"

echo "== 12. End state =="
kill %% 2>/dev/null; pkill -f "twinusb.py tunnel" ; sleep 1
check "$(psk A)" "$(psk B)" "both sites end on the same key"
LA=$($T info /mnt/stickA/reservoir.bin 2>/dev/null | awk '/current key/{print $3}'); LB=$($T info /mnt/stickB/reservoir.bin 2>/dev/null | awk '/current key/{print $3}')
wiped_ok A $LA && wiped_ok B $LB && ok "every key up to the current one (A: $LA, B: $LB) is wiped from both sticks; the next is intact" || bad "wipe check"
grep -c "" $W/build.err >/dev/null; grep -h -i "traceback\|error" $W/leader.log $W/follower*.log | head -3

echo
echo "RESULT: $pass passed, $fail failed"
