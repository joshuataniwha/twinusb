#!/bin/bash
# Transfer-mode tests: normal use, plus every attack found in the self-review.
# Needs Python 3.8+ and the "cryptography" package. No root, no network. ~1 minute.
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; T="python3 $ROOT/twinusb.py"
W=$(mktemp -d /tmp/twinusb-test.XXXXXX); trap 'rm -rf "$W"' EXIT; cd "$W"; umask 022
pass=0; fail=0
ok()  { echo "  PASS  $1"; pass=$((pass+1)); }
bad() { echo "  FAIL  $1"; fail=$((fail+1)); }
check() { if [ "$1" = "$2" ]; then ok "$3"; else bad "$3 (got '$1', wanted '$2')"; fi; }
refused() { if "${@:2}" >/dev/null 2>"$W/err"; then bad "$1 (was accepted)"; else ok "$1"; fi; }
tamper_flag() { python3 - "$1" "$2" <<'E'
import hashlib, struct, sys
d = bytearray(open(sys.argv[1], "rb").read())
flags = struct.unpack_from("<I", d, 48)[0]
struct.pack_into("<I", d, 48, flags & ~int(sys.argv[2]))
d[101:133] = hashlib.sha256(bytes(d[:101])).digest()   # the public checksum is easy to redo
open(sys.argv[1], "wb").write(d)
E
}
mkdir a b c d; A=a/reservoir.bin; B=b/reservoir.bin
printf 'kedeni toleko bakuga fadevi\n' > pw; chmod 600 pw; P="--passphrase-file pw"
echo "the quick brown fox" > small; head -c 300000 /dev/urandom > big

echo "== Build and verify =="
$T build a b --size-mb 1 $P >build.log 2>/dev/null
FP=$(awk '/^fingerprint/{print $2}' build.log)
$T verify $B $P --expect "$FP" | grep -q MATCH && ok "twin stick's fingerprint matches the build record" || bad "verify"
refused "a wrong fingerprint is rejected" $T verify $B $P --expect 00000000000000000000000000000000

echo "== Normal use =="
$T send $A big m1 $P >/dev/null; $T send $A small m2 $P >/dev/null; $T send $B small m3 $P >/dev/null
$T receive $B m2 o2 $P >/dev/null; $T receive $B m1 o1 $P >/dev/null; $T receive $A m3 o3 $P >/dev/null
cmp -s big o1 && cmp -s small o2 && cmp -s small o3 && ok "files arrive intact in both directions, even out of order" || bad "round trip"
check "$(stat -c %a o1)" 600 "decrypted files are readable only by their owner"
check "$(python3 -c "import struct;print(struct.unpack('<Q',open('m1','rb').read()[24:32])[0], struct.unpack('<Q',open('m3','rb').read()[24:32])[0])")" "0 32767" "stick A counts up from the first key, stick B down from the last"

echo "== Replay, tampering and forgery =="
cp m1 m1copy; refused "a replayed transfer is refused" $T receive $B m1copy x $P
$T send $A small m4 $P >/dev/null
python3 -c "d=bytearray(open('m4','rb').read()); d[50]^=1; open('m4bad','wb').write(d)"
refused "a transfer altered by one bit is refused" $T receive $B m4bad x $P
$T receive $B m4 o4 $P >/dev/null && ok "the genuine transfer still works after the forgery" || bad "forgery burned the key"
$T send $A small m5 $P >/dev/null
refused "a stick will not accept its own transfer reflected back" $T receive $A m5 x $P
echo "wrong words entirely here" > badpw; chmod 600 badpw
refused "a wrong passphrase is refused" $T receive $B m5 x --passphrase-file badpw
chmod 644 pw; refused "a passphrase file other users can read is refused" $T send $A small x $P; chmod 600 pw

echo "== Self-review finding 1: parallel sends =="
for i in $(seq 1 40); do $T send $A small p$i $P > l$i 2>&1 & done; wait
check "$(cat l* | grep -o 'sent with key [0-9]*' | sort -u | wc -l)" 40 "40 simultaneous sends used 40 different keys"
n=0; for i in $(seq 1 40); do $T receive $B p$i x $P >/dev/null 2>&1 && n=$((n+1)); done
check "$n" 40 "all 40 decrypt at the twin"

echo "== Self-review finding 2: editing the stick's header =="
cp $B B.good
tamper_flag $B 4; refused "switching stick B's role is detected" $T send $B small x $P
grep -q "altered" err && ok "and reported as an altered header" || bad "wrong error: $(cat err)"
cp B.good $B; tamper_flag $B 1
refused "clearing the passphrase-lock flag is refused" $T send $B small x $P
cp B.good $B

echo "== Self-review finding 3: a stick restored from a copy =="
cp $A A.img; cp $A.state A.state.img; $T send $A small c1 $P >/dev/null
cp A.img $A; cp A.state.img $A.state; $T send $A big c2 $P >/dev/null
check "$(python3 -c "a=open('c1','rb').read(); b=open('c2','rb').read(); print(a[24:32]==b[24:32], a[32:44]!=b[32:44])")" "True True" "the key number repeats, but each transfer has its own random nonce"

echo "== Lost state file =="
rm $A.state; $T send $A small r1 $P >/dev/null 2>&1 && $T receive $B r1 x $P >/dev/null 2>&1 && ok "position is recovered from the stick and sending continues" || bad "recovery"

echo "== Low-key warning and hard stop (tiny pair: warn at 3,276 keys, reserve 327) =="
$T build c d --size-mb 1 --no-passphrase >/dev/null 2>&1; U="--allow-unlocked"
refused "an unlocked stick is refused unless explicitly allowed" $T send c/reservoir.bin small x
echo '{"sent": 29490, "peer": 0}' > c/reservoir.bin.state
$T send c/reservoir.bin small x $U 2>&1 | grep -q "WARNING: only" && ok "a warning appears when keys run low" || bad "no low-key warning"
echo '{"sent": 20000, "peer": 12441}' > c/reservoir.bin.state
refused "sending stops at the safety reserve, counting the twin's usage" $T send c/reservoir.bin small x $U
echo short > shortpw; chmod 600 shortpw
refused "a weak passphrase is rejected at build time" $T build a b --force --size-mb 1 --passphrase-file shortpw
grep -q "shorter than" err && ok "with a message pointing to the generator" || bad "wrong error: $(cat err)"
refused "transfer sticks cannot be used for a tunnel" $T tunnel $A wg0 X --dry-run $P

echo "== Transfer log, receipts and resending =="
rm -rf a b; mkdir a b; $T build a b --size-mb 1 $P >/dev/null 2>&1
pending() { $T log $A --pending $P 2>/dev/null | grep -c "awaiting receipt"; }
$T send $A small s1.twin $P >/dev/null
check "$(pending)" 1 "a new send is listed as awaiting a receipt"
$T receive $B s1.twin got1 $P >/dev/null
[ "$(stat -c %s s1.twin.receipt)" = 64 ] && ok "receiving writes a 64-byte receipt for the sender" || bad "receipt file"
$T confirm $A s1.twin.receipt $P | grep -q "confirmed" && ok "the sender checks the receipt and marks the send confirmed" || bad "confirm"
check "$(pending)" 0 "nothing is left awaiting a receipt"
python3 -c "d=bytearray(open('s1.twin.receipt','rb').read()); d[40]^=1; open('forged.receipt','wb').write(d)"
refused "a forged receipt is rejected" $T confirm $A forged.receipt $P
grep -q "NOT genuine" err && ok "and reported as not genuine" || bad "wrong error: $(cat err)"

$T send $A big s2.twin $P >/dev/null
python3 -c "d=bytearray(open('s2.twin','rb').read()); d[5000]^=1; open('s2.damaged','wb').write(d)"
refused "a transfer damaged in transit is refused" $T receive $B s2.damaged got2 $P
$T log $B --failed $P | grep -q "integrity check failed" && ok "the receiving site's log records the failure and its reason" || bad "failure not logged"
$T receive $B s2.twin got2 $P >/dev/null && cmp -s big got2 && ok "delivering the same encrypted file again then succeeds (its key was untouched)" || bad "redelivery"

LOST=$($T send $A small s3.twin $P | grep -o 'key [0-9]*' | cut -d' ' -f2); rm s3.twin
check "$($T log $A --pending $P | grep -c "key  *$LOST ")" 1 "a transfer lost in transit shows as awaiting a receipt (key $LOST)"
$T resend $A $LOST $P > resend.out 2>&1; NEW=$(grep -o 'sent with key [0-9]*' resend.out | cut -d' ' -f4)
[ -n "$NEW" ] && [ "$NEW" != "$LOST" ] && ok "resend encrypts the original file again under a fresh key ($NEW, not $LOST)" || bad "resend: $(cat resend.out)"
$T log $A $P | grep -q "resent as key $NEW" && ok "the log shows key $LOST was replaced by key $NEW" || bad "log lacks resend link"
$T receive $B s3.twin got3 $P >/dev/null && cmp -s small got3 && $T confirm $A s3.twin.receipt $P >/dev/null && ok "the resent file arrives and is confirmed" || bad "resent delivery"
check "$(pending)" 1 "only the damaged-then-redelivered send still awaits its receipt"
refused "resending a transfer that was already replaced is refused" $T resend $A $LOST $P
refused "resending an unknown key number is refused" $T resend $A 9999 $P
PEND=$($T log $A --pending $P | grep -o 'key  *[0-9]*' | head -1 | tr -dc 0-9); echo changed >> big
refused "resend stops if the original file has changed since" $T resend $A $PEND $P
$T resend $A $PEND $P --allow-changed >/dev/null 2>&1 && ok "unless the change is explicitly allowed" || bad "allow-changed"

check "$(stat -c %a $A.log)" 600 "the log is readable only by its owner"
python3 "$ROOT/tests/check_log.py" $A.log pw && ok "every log line is valid, and none holds the passphrase or key material" || bad "log contents"
N0=$(wc -l < $A.log); $T send $A small quiet.twin $P --no-log >/dev/null
check "$(wc -l < $A.log)" "$N0" "--no-log records nothing"
for i in $(seq 1 30); do $T send $A small q$i $P >/dev/null 2>&1 & done; wait
python3 "$ROOT/tests/check_log.py" $A.log pw 30 && ok "30 simultaneous sends each wrote an intact log line" || bad "concurrent logging"

echo; echo "RESULT: $pass passed, $fail failed"; [ "$fail" = 0 ]
