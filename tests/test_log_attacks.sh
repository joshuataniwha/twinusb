#!/bin/bash
# Attacks on the log, receipt and resend features, from the second self-review.
# Each one worked against the first version of those features. All must now fail.
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; T="python3 $ROOT/twinusb.py"
W=$(mktemp -d /tmp/twinusb-atk.XXXXXX); trap 'rm -rf "$W"' EXIT; cd "$W"
mkdir a b in; A=a/reservoir.bin; B=b/reservoir.bin
printf 'kedeni toleko bakuga fadevi\n' > pw; chmod 600 pw; P="--passphrase-file pw"
CP="$P"; pass=0; fail=0
echo "yes" > small; head -c 20000 /dev/urandom > big
$T build a b --size-mb 1 $P >/dev/null 2>&1
verdict() { if [ "$1" = 1 ]; then echo "  FAIL  attack worked: $2"; fail=$((fail+1)); else echo "  PASS  blocked: $2"; pass=$((pass+1)); fi; }

echo "A. Forged log line makes 'resend' overwrite a file of the attacker's choosing"
echo "precious settings" > important.cfg
python3 - <<'PY'
import json, hashlib, os
e = {"t":"2026-12-03T00:00:00Z","event":"send","key":7,"file":os.path.abspath("small"),
     "out":os.path.abspath("important.cfg"),"bytes":4,
     "sha256":hashlib.sha256(open("small","rb").read()).hexdigest(),"receipt":"00"*32}
open("a/reservoir.bin.log","a").write(json.dumps(e)+"\n")
PY
$T resend $A 7 $P >/dev/null 2>&1
grep -q "precious settings" important.cfg && v=0 || v=1; verdict $v "attacker with write access to the log overwrote important.cfg"

echo "B. Reading the sender's log is enough to forge a delivery receipt"
K=$($T send $A big undelivered.twin $P | grep -o 'key [0-9]*' | cut -d' ' -f2)
python3 - "$K" <<'PY'
import json, struct, sys
k = int(sys.argv[1]); pair = open("a/reservoir.bin","rb").read(64)[12:28]
for line in open("a/reservoir.bin.log"):
    e = json.loads(line)
    if e.get("event") == "send" and e.get("key") == k:
        # the first version stored the receipt itself; now only its hash is there
        value = e.get("receipt") or e.get("receipt_sha256")
        open("forged.receipt","wb").write(struct.pack("<8s16sQ", b"TWINRCP1", pair, k) + bytes.fromhex(value))
PY
[ -f forged.receipt ] && $T confirm $A forged.receipt $CP >/dev/null 2>&1 && v=1 || v=0
verdict $v "a transfer that never arrived was marked confirmed"

echo "C. The log lets a reader test guesses about what a file contained"
python3 - <<'PY' && v=1 || v=0
import json, hashlib, sys
guess = hashlib.sha256(b"yes\n").hexdigest()
hit = any(guess in line for line in open("a/reservoir.bin.log"))
sys.exit(0 if hit else 1)
PY
$T send $A small s.twin $P >/dev/null 2>&1
python3 - <<'PY' && v=1 || v=0
import hashlib, sys
guess = hashlib.sha256(b"yes\n").hexdigest()
sys.exit(0 if any(guess in line for line in open("a/reservoir.bin.log") if '"key": 7' not in line) else 1)
PY
verdict $v "guessing the file's content ('yes') matched the hash stored in the log"

echo "D. A planted link in the incoming folder redirects the receipt onto another file"
echo "do not overwrite me" > victim.txt
$T send $A small in/x.twin $P >/dev/null 2>&1
ln -s "$W/victim.txt" in/x.twin.receipt
$T receive $B in/x.twin got.x $P >/dev/null 2>&1
grep -q "do not overwrite me" victim.txt && v=0 || v=1; verdict $v "receipt was written through the link, destroying victim.txt"

echo "E. A hostile file name puts terminal control codes into the log display"
$T send $A small plain.twin $P >/dev/null 2>&1
EVIL=$(printf 'in/evil\033[2Jname.twin'); cp plain.twin "$EVIL"; printf 'junk' >> "$EVIL"
$T receive $B "$EVIL" got.e $P >/dev/null 2>&1
$T log $B $CP 2>/dev/null | grep -q "$(printf '\033')" && v=1 || v=0; verdict $v "escape character reached the terminal from 'log'"

echo "F. A fake 'confirm' line hides a transfer that never arrived"
K2=$($T send $A big lost.twin $P | grep -o 'key [0-9]*' | cut -d' ' -f2); rm -f lost.twin
printf '{"event": "confirm", "key": %s, "t": "2026-12-03T00:00:00Z"}\n' "$K2" >> a/reservoir.bin.log
$T log $A --pending $CP 2>/dev/null | grep -q "key  *$K2 " && v=0 || v=1; verdict $v "lost transfer (key $K2) no longer shows as awaiting a receipt"

echo; echo "RESULT: $pass passed, $fail failed"; [ "$fail" = 0 ]
