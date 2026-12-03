#!/usr/bin/env python3
"""
twinusb.py - Twin USB: build a matched pair of key sticks and use them.

No public-key cryptography protects your data: both sticks hold the same block
of random 256-bit keys, and every key is used exactly once, then wiped.

WHERE TO START READING
  README.md says what this is for. DESIGN.md says why it is built this way.
  docs/CODE-TOUR.md walks through this file step by step. The rest of this
  comment is the exact reference for the file formats and messages.

WORDS USED IN THIS FILE
  pair         two sticks holding the same keys, identified by a pair ID
  reservoir    the file of keys on one stick (reservoir.bin)
  stick key    one 32-byte key from the reservoir, known by its number
  master key   derived from the passphrase; unlocks a stick
  stick A / B  the two sticks of a pair. In transfer mode A counts up and B
               counts down. In tunnel mode A leads and B follows.

MAP OF THIS FILE, IN ORDER
  small helpers                    die, warn, generate_passphrase, xor
  passphrase, header and locking   derive_master, read_header, unlock, Locked
  reading and wiping keys          take_key, wipe_key
  transfer state                   load_transfer_state, thresholds
  commands                         cmd_build, cmd_verify, cmd_info
  transfer log and receipts        log_event, read_log, receipt_value
  transfer mode                    do_send, cmd_receive, cmd_resend, cmd_confirm
  tunnel mode                      tunnel_lead, tunnel_follow, cmd_tunnel
  command line                     main

RESERVOIR FILE FORMAT v4 (reservoir.bin on each stick)
  Header, 4096 bytes, little-endian:
    0    8 bytes   magic  b"TWINUSB1"
    8    4 bytes   format version (4)
    12   16 bytes  pair ID (random, unique per build)
    28   8 bytes   reserved (zero)
    36   4 bytes   reserved (zero)
    40   8 bytes   key count
    48   4 bytes   flags: bit 0 = passphrase locked, bit 1 = transfer mode,
                          bit 2 = this stick is B
    52   16 bytes  scrypt salt (zeros if not locked)
    68   32 bytes  passphrase check value (zeros if not locked)
    100  1 byte    scrypt cost, log2(N)
    101  32 bytes  SHA-256 of bytes 0..100 (detects accidental damage)
    133  32 bytes  HMAC-SHA-256 of bytes 0..100 under the passphrase key
                   (detects deliberate changes; zeros if not locked)
  Body:
    key i is the 32 bytes at offset 4096 + 32*i.
    If locked, the body is stored XORed with a mask. The mask for each
    4096-byte page p is SHAKE-256(master || pair ID || p), where
    master = scrypt(passphrase, salt).

TRANSFER MODE (default)
  One key per file sent. Stick A takes keys from the first one upward, stick B
  from the last one downward, so the pair shares a single pool and a one-way
  link can use nearly all of it. Each stick tracks its own position and the
  other stick's position as seen on received transfers.
    - A warning is printed once fewer than --warn-at keys remain (default
      1,000,000).
    - Sending stops when only the safety reserve (10,000 keys) remains, so the
      two sticks cannot meet unless more than that many transfers are still
      undelivered.
  A key is wiped from the stick before the encrypted file is written (sender)
  or as soon as the transfer is verified (receiver). A replayed, duplicated or
  altered transfer is refused.

TRANSFER FILE FORMAT (.twin)
    0   8 bytes   magic b"TWINMSG2"
    8   16 bytes  pair ID
    24  8 bytes   key number
    32  12 bytes  random nonce
    44  rest      AES-256-GCM ciphertext and tag; the 44 header bytes are
                  authenticated. The AES key is HMAC-SHA-256(stick key,
                  label || sender) so the two directions never share a key.

TRANSFER LOG, RECEIPTS AND RESENDING
  Every send, receive and refused transfer is appended to a log, one JSON
  line each, in <reservoir>.log (or --log PATH). It records the time, key
  number, file names, size and outcome. It never holds keys or the
  passphrase. It does reveal file names and times to anyone who can read it;
  use --log to keep it off the stick, or --no-log to record nothing.
  Each line carries an HMAC under a key derived from the passphrase. Lines
  that fail it are ignored by resend and confirm, so someone who can write
  to the log cannot make the tool act on entries of their own. (Deleting
  lines is not detected.) The file fingerprint in the log is keyed as well,
  and only a hash of the expected receipt is stored.
    receive  also writes a small receipt file (64 bytes). It proves the twin
             stick held the key and accepted the transfer.
    confirm  on the sending side checks a receipt and marks the send confirmed.
    log --pending   lists sends with no receipt yet. Add --passphrase-file to
             have the log verified before it is shown.
    resend <key>    sends that file again from its original location, always
             with a FRESH key. The old key is never used again.
  If a transfer was damaged in transit, the receiver's key is untouched, so
  the sender can also simply deliver the same .twin file again.
  Log times use the system clock for display only; nothing depends on them.

TUNNEL MODE
  Keeps a WireGuard tunnel's preshared key changing, with no clocks involved.
  Stick A leads and stick B follows. Before each change the leader sends the
  follower the NUMBER of the next key (never the key), with a proof computed
  from that key. The follower checks the proof against its own copy, loads
  the key and confirms; the leader then loads it too. The two system clocks
  never need to agree: the leader only measures elapsed time.
    Control message, 77 bytes over UDP:
      0   8 bytes   magic b"TWINTUN1"
      8   1 byte    type: 1 = propose, 2 = confirm, 3 = hello
      9   16 bytes  pair ID
      25  8 bytes   key number
      33  12 bytes  random nonce
      45  32 bytes  HMAC-SHA-256 of bytes 0..44 under a key derived from
                    stick key N (zeros for hello)
    The WireGuard preshared key is HMAC-SHA-256(stick key N, label), so the
    proof and the tunnel key are never the same value.
  A forged, altered or replayed message is ignored and costs no keys. Lost
  messages are retried; the running session carries on meanwhile. Keys are
  wiped as they are taken (leader) or accepted (follower).

SAFETY RULES THE TOOL ENFORCES
  - Every command that touches keys holds an exclusive lock on the stick.
  - A stick that is not passphrase-locked is refused unless --allow-unlocked
    is given. If you built a locked pair and see that refusal, the stick has
    been altered: destroy the pair.
  - Never copy, image, back up or restore a stick. A restored stick would
    hand out keys that were already used.

REQUIREMENTS
  Linux or macOS, Python 3.8+. send and receive need the "cryptography"
  package. build, verify, info, passphrase and tunnel need only Python.

USAGE
  Build a pair on an offline machine and show a generated passphrase once:
    sudo ./twinusb.py build /mnt/stickA /mnt/stickB --generate-passphrase \\
         --hwrng /dev/hwrng

  Check a stick before first use (prints the same fingerprint as build):
    ./twinusb.py verify /mnt/stick/reservoir.bin --passphrase-file pass.txt

  Send and receive:
    ./twinusb.py send /mnt/stick/reservoir.bin report.pdf report.pdf.twin \\
         --passphrase-file pass.txt
    ./twinusb.py receive /mnt/stick/reservoir.bin report.pdf.twin report.pdf \\
         --passphrase-file pass.txt

  Confirm delivery, see what is outstanding, send something again:
    ./twinusb.py confirm /mnt/stick/reservoir.bin report.pdf.twin.receipt \\
         --passphrase-file pass.txt
    ./twinusb.py log /mnt/stick/reservoir.bin --pending --passphrase-file pass.txt
    ./twinusb.py resend /mnt/stick/reservoir.bin 17 --passphrase-file pass.txt

  Status:
    ./twinusb.py info /mnt/stick/reservoir.bin

  Tunnel mode (one long-running command per site; stick A leads):
    sudo ./twinusb.py build /mnt/stickA /mnt/stickB --mode tunnel \\
         --generate-passphrase
    siteB$ sudo ./twinusb.py tunnel /mnt/stick/reservoir.bin wg0 <A-public-key> \\
         --listen 51821 --passphrase-file /root/twinusb.pass
    siteA$ sudo ./twinusb.py tunnel /mnt/stick/reservoir.bin wg0 <B-public-key> \\
         --peer-addr siteB.example:51821 --every 3600 \\
         --passphrase-file /root/twinusb.pass

  The passphrase comes from --passphrase-file (which must be readable only by
  its owner) or an interactive prompt.
"""
import argparse
import base64
import getpass
import hashlib
import hmac
import json
import os
import secrets
import select
import socket
import struct
import subprocess
import sys
import tempfile
import time

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None

MAGIC = b"TWINUSB1"
VERSION = 4
HEADER_SIZE = 4096
KEY_SIZE = 32
ZERO_KEY = b"\0" * KEY_SIZE
PAGE = 4096
HEADER_FMT = "<8sI16sQIQI16s32sB"
HEADER_LEN = struct.calcsize(HEADER_FMT)  # 101
SUM_OFF = HEADER_LEN
MAC_OFF = SUM_OFF + 32
FLAG_LOCKED = 1
FLAG_TRANSFER = 2
FLAG_ROLE_B = 4
MSG_MAGIC = b"TWINMSG2"
MSG_HEADER = struct.Struct("<8s16sQ12s")  # magic, pair id, key number, nonce
RCP_MAGIC = b"TWINRCP1"
RCP_HEADER = struct.Struct("<8s16sQ")  # magic, pair id, key number
MAX_TRANSFER = 1024 ** 3  # 1 GiB per transfer (held in memory)
CHUNK = 4 * 1024 * 1024  # multiple of PAGE
KDF_DEFAULT = 17  # scrypt N = 2**17, about 128 MB of memory per unlock
KDF_RANGE = (14, 22)
MIN_PASSPHRASE = 16
RESERVE = 10_000
WARN_AT = 1_000_000
TUN_MAGIC = b"TWINTUN1"
TUN_PKT = struct.Struct("<8sB16sQ12s")  # magic, type, pair id, key number, nonce
T_PROPOSE, T_ACK, T_HELLO = 1, 2, 3
TUN_TRIES = 5        # sends of one proposal before giving up on that key
TUN_RETRY = 2.0      # seconds between those sends
TUN_BACKOFF = 15.0   # pause after giving up, before proposing the next key
HELLO_GAP = 10.0     # a follower's hello can trigger at most one change per gap
WG_DIRS = ("/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin",
           "/bin", "/sbin", "/opt/homebrew/bin")

# Made-up words: 3 syllables each, 75 possible syllables, so about 18.7 bits
# per word. Six words give about 112 bits. Letters that look or sound alike
# (c/k, q, j, w, x, y) are left out so words survive being read aloud.
CONSONANTS = "bdfghklmnprstvz"
VOWELS = "aeiou"


# --------------------------------------------------------------- small helpers

def die(msg):
    """Print an error and stop. Every refusal in the tool goes through here."""
    sys.exit("error: " + msg)


def warn(msg):
    """Print a warning to standard error without stopping."""
    print("WARNING: " + msg, file=sys.stderr)


def generate_passphrase(words=6, syllables=3):
    """Return a random passphrase of made-up, pronounceable words.

    Each word is `syllables` consonant-vowel pairs chosen with the `secrets`
    module. Six three-syllable words carry about 112 bits, more than six words
    from a standard word list.
    """
    return " ".join(
        "".join(secrets.choice(CONSONANTS) + secrets.choice(VOWELS)
                for _ in range(syllables))
        for _ in range(words)
    )


def xor(a, b):
    """XOR two byte strings of equal length.

    Done through big integers, which is far faster in Python than looping over
    bytes.
    """
    return (int.from_bytes(a, "little") ^ int.from_bytes(b, "little")).to_bytes(
        len(a), "little"
    )


# ---------------------------------------------- passphrase, header and locking

def derive_master(passphrase, salt, log2n):
    """Turn the passphrase into the 32-byte master key with scrypt.

    scrypt is deliberately slow and memory-hungry, so guessing passphrases is
    expensive. Everything secret about a locked stick hangs off this key: the
    mask over the stored keys, the header's MAC and the log key.
    """
    return hashlib.scrypt(passphrase, salt=salt, n=2 ** log2n, r=8, p=1,
                          maxmem=2 ** (log2n + 11), dklen=32)


def check_value(master):
    """Value stored in the header to tell a right passphrase from a wrong one.

    It is derived one-way from the master key, so storing it gives nothing
    away.
    """
    return hmac.new(master, b"twinusb passphrase check", hashlib.sha256).digest()


def header_mac(master, head):
    """HMAC over the header fields under the master key.

    This is what stops someone who handles a stick from editing its settings
    (for example which stick is A and which is B) without the passphrase.
    """
    return hmac.new(master, b"twinusb header v3" + head, hashlib.sha256).digest()


def transfer_key(stick_key, sender_role):
    """AES key for one transfer; differs by direction even for the same stick key."""
    return hmac.new(stick_key, b"twinusb transfer v3" + bytes([sender_role]),
                    hashlib.sha256).digest()


def mask(master, pair_id, first_page, length):
    """Mask bytes for `length` body bytes starting at page `first_page`."""
    out = []
    for p in range(first_page, first_page + (length + PAGE - 1) // PAGE):
        out.append(
            hashlib.shake_256(master + pair_id + p.to_bytes(8, "little")).digest(PAGE)
        )
    return b"".join(out)[:length]


def get_passphrase(args, confirm=False):
    """Read the passphrase from --passphrase-file or an interactive prompt.

    A passphrase file that other users can read is refused. With confirm=True,
    used when building a pair, the prompt asks twice.
    """
    if getattr(args, "passphrase_file", None):
        try:
            st = os.stat(args.passphrase_file)
            with open(args.passphrase_file, "rb") as f:
                pw = f.read().rstrip(b"\r\n")
        except OSError as e:
            die(f"cannot read passphrase file: {e}")
        if st.st_mode & 0o077 and not (st.st_mode & 0o170000 == 0o010000):
            die("passphrase file is readable by other users - "
                "run: chmod 600 " + args.passphrase_file)
    elif sys.stdin.isatty():
        pw = getpass.getpass("Passphrase: ").encode()
        if confirm and getpass.getpass("Repeat passphrase: ").encode() != pw:
            die("passphrases do not match")
    else:
        die("a passphrase is needed: use --passphrase-file or run interactively")
    if not pw:
        die("empty passphrase")
    return pw


def read_header(f):
    """Parse and sanity-check the 4096-byte header at the start of a reservoir.

    Returns a dict of its fields. This step only catches accidental damage,
    using a plain checksum. Deliberate changes are caught later by `unlock`,
    which checks the header's HMAC once the passphrase is known.
    """
    f.seek(0)
    raw = f.read(HEADER_SIZE)
    if len(raw) < HEADER_SIZE:
        die("file is too short to be a reservoir")
    head = raw[:HEADER_LEN]
    magic, version, pair_id, epoch0, interval, count, flags, salt, check, kdf = (
        struct.unpack(HEADER_FMT, head)
    )
    if magic != MAGIC:
        die("not a Twin USB reservoir")
    if version != VERSION:
        die(f"reservoir format v{version} is not supported by this version "
            f"(v{VERSION}) - rebuild the pair")
    if hashlib.sha256(head).digest() != raw[SUM_OFF:SUM_OFF + 32]:
        die("reservoir header is damaged")
    if not KDF_RANGE[0] <= kdf <= KDF_RANGE[1] or count < 1:
        die("reservoir header holds impossible values")
    transfer = bool(flags & FLAG_TRANSFER)
    return dict(pair_id=pair_id, epoch0=epoch0, interval=interval, count=count,
                locked=bool(flags & FLAG_LOCKED), salt=salt, check=check, kdf=kdf,
                transfer=transfer, role=1 if flags & FLAG_ROLE_B else 0,
                head=head, mac=raw[MAC_OFF:MAC_OFF + 32])


def unlock(args, h):
    """Return the master key for a locked reservoir, or None if unlocked."""
    if not h["locked"]:
        if not getattr(args, "allow_unlocked", False):
            die("this stick is NOT passphrase-locked. If you built a locked pair, "
                "the stick has been altered: do not use it, destroy the pair. "
                "To use an unlocked stick on purpose, add --allow-unlocked")
        return None
    master = derive_master(get_passphrase(args), h["salt"], h["kdf"])
    if not hmac.compare_digest(check_value(master), h["check"]):
        die("wrong passphrase")
    if not hmac.compare_digest(header_mac(master, h["head"]), h["mac"]):
        die("the stick's header has been altered - do not use it, destroy the pair")
    return master


class Locked:
    """Exclusive lock on the reservoir file for the duration of a with-block."""

    def __init__(self, f):
        """Remember which open file to lock."""
        self.f = f

    def __enter__(self):
        """Take the lock, waiting if another process holds it."""
        if fcntl is None:
            die("this command needs Linux or macOS (file locking)")
        fcntl.flock(self.f.fileno(), fcntl.LOCK_EX)

    def __exit__(self, *exc):
        """Release the lock."""
        fcntl.flock(self.f.fileno(), fcntl.LOCK_UN)


def write_atomic(path, data, private=True):
    """Write `data` to `path` by creating a new file and renaming it into place.

    A link planted at `path` is replaced, never followed. With private=True
    the file is readable only by its owner.
    """
    folder = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(dir=folder, prefix=".twinusb-")
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        if not private:
            mask = os.umask(0)
            os.umask(mask)
            os.chmod(tmp, 0o666 & ~mask)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def write_private(path, data):
    """Write a file atomically, readable only by its owner."""
    write_atomic(path, data, private=True)


# ---------------------------------------- reading and wiping keys on the stick

def stored_is_wiped(f, index):
    """True if key `index` has been overwritten with zeros on the stick.

    Looks only at the stored bytes, so it needs no passphrase.
    """
    f.seek(HEADER_SIZE + index * KEY_SIZE)
    return f.read(KEY_SIZE) in (ZERO_KEY, b"")


def take_key(f, h, master, index):
    """Read key `index`, or return None if it has already been used and wiped."""
    offset = index * KEY_SIZE
    f.seek(HEADER_SIZE + offset)
    key = f.read(KEY_SIZE)
    if len(key) != KEY_SIZE or key == ZERO_KEY:
        return None
    if master:
        page_mask = mask(master, h["pair_id"], offset // PAGE, PAGE)
        key = xor(key, page_mask[offset % PAGE:offset % PAGE + KEY_SIZE])
    return key


def wipe_key(f, index):
    """Overwrite key `index` with zeros and force the write to the device.

    Flash memory may still keep an old copy internally. See "Known limitations"
    in DESIGN.md.
    """
    f.seek(HEADER_SIZE + index * KEY_SIZE)
    f.write(ZERO_KEY)
    f.flush()
    os.fsync(f.fileno())


# -------------------------------------------------------------- transfer state

def wiped_run(count, is_wiped):
    """Length of the unbroken run of wiped keys starting at lane position 0."""
    if not is_wiped(0):
        return 0
    lo, step = 0, 1
    while lo + step < count and is_wiped(lo + step):
        lo += step
        step *= 2
    hi = min(lo + step, count)
    while hi - lo > 1:
        mid = (lo + hi) // 2
        if is_wiped(mid):
            lo = mid
        else:
            hi = mid
    return lo + 1


def load_transfer_state(f, h, path):
    """Return {'sent', 'peer'}: keys this stick has used, keys seen used by its twin."""
    count = h["count"]
    try:
        with open(path) as s:
            st = json.load(s)
        sent, peer = int(st["sent"]), int(st["peer"])
        if 0 <= sent <= count and 0 <= peer <= count:
            return {"sent": sent, "peer": peer}
    except (OSError, ValueError, KeyError, TypeError):
        pass
    # State file missing or unreadable: work the positions out from the stick.
    bottom = wiped_run(count, lambda j: stored_is_wiped(f, j))
    top = wiped_run(count, lambda j: stored_is_wiped(f, count - 1 - j))
    sent, peer = (bottom, top) if h["role"] == 0 else (top, bottom)
    if sent or peer:
        warn(f"state file {path} was missing or damaged; "
             f"position recovered from the stick")
    return {"sent": sent, "peer": peer}


def save_state(path, st):
    """Save the small JSON state file beside the reservoir, atomically."""
    write_private(path, (json.dumps(st) + "\n").encode())


def thresholds(count, warn_at):
    """Scale the reserve and warning down for small test reservoirs."""
    return min(RESERVE, count // 100), min(warn_at, count // 10)


# ----------------------------------- commands: build, passphrase, verify, info

def online_interfaces():
    """Yield the names of network interfaces that are up (Linux only).

    Used to warn when a pair is being built on a machine that is online.
    """
    try:
        for name in sorted(os.listdir("/sys/class/net")):
            if name == "lo":
                continue
            with open(f"/sys/class/net/{name}/operstate") as s:
                if s.read().strip() == "up":
                    yield name
    except OSError:
        return


def cmd_build(args):
    """build: create a new pair by writing the same random keys to two sticks.

    In order: check the arguments; set up the passphrase lock; write each
    stick's header (the two differ only in the A/B flag); then stream random
    keys to both sticks together, masking them on the way if the pair is
    locked. Finally print the pair ID and the fingerprint used by `verify`.
    """
    if args.size_mb < 1:
        die("--size-mb must be at least 1")
    if not KDF_RANGE[0] <= args.kdf_cost <= KDF_RANGE[1]:
        die(f"--kdf-cost must be between {KDF_RANGE[0]} and {KDF_RANGE[1]}")
    count = (args.size_mb * 1024 * 1024) // KEY_SIZE
    paths = [os.path.join(d, "reservoir.bin") for d in (args.stick_a, args.stick_b)]
    if os.path.realpath(paths[0]) == os.path.realpath(paths[1]):
        die("the two sticks must be different locations")
    for p in paths:
        if os.path.exists(p) and not args.force:
            die(f"{p} already exists (use --force to overwrite)")

    up = list(online_interfaces())
    if up:
        warn(f"this machine has a live network interface ({', '.join(up)}). "
             f"Build pairs on a machine that is offline.")

    hw = []
    for src in args.hwrng or []:
        try:
            hw.append((src, open(src, "rb", buffering=0)))
        except OSError as e:
            die(f"cannot open random source {src}: {e}")

    pair_id = os.urandom(16)
    generated = None
    if args.no_passphrase:
        master, flags, salt, check = None, 0, b"\0" * 16, b"\0" * 32
        warn("building an UNLOCKED pair: anyone who copies a stick has the keys, "
             "and every command will need --allow-unlocked.")
    else:
        salt = os.urandom(16)
        if args.generate_passphrase:
            generated = generate_passphrase()
            pw = generated.encode()
        else:
            pw = get_passphrase(args, confirm=True)
            if len(pw) < MIN_PASSPHRASE:
                die(f"passphrase is shorter than {MIN_PASSPHRASE} characters. "
                    f"Use --generate-passphrase for a strong one.")
        master = derive_master(pw, salt, args.kdf_cost)
        flags, check = FLAG_LOCKED, check_value(master)

    transfer = args.mode == "transfer"
    if transfer:
        flags |= FLAG_TRANSFER
    headers = []
    for role_flag in (0, FLAG_ROLE_B):
        head = struct.pack(HEADER_FMT, MAGIC, VERSION, pair_id, 0, 0,
                           count, flags | role_flag, salt, check, args.kdf_cost)
        mac = header_mac(master, head) if master else b"\0" * 32
        headers.append(
            (head + hashlib.sha256(head).digest() + mac).ljust(HEADER_SIZE, b"\0"))

    open_flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    files = [os.fdopen(os.open(p, open_flags, 0o600), "wb") for p in paths]
    digest = hashlib.sha256()
    try:
        for f, header in zip(files, headers):
            f.write(header)
        remaining, page = count * KEY_SIZE, 0
        while remaining:
            n = min(CHUNK, remaining)
            block = os.urandom(n)
            for src, h in hw:
                extra = b""
                while len(extra) < n:
                    got = h.read(n - len(extra))
                    if not got:
                        die(f"random source {src} ran dry")
                    extra += got
                block = xor(block, extra)
            digest.update(block)  # fingerprint covers the raw keys
            if master:
                block = xor(block, mask(master, pair_id, page, n))
            for f in files:
                f.write(block)
            remaining -= n
            page += n // PAGE
        for f in files:
            f.flush()
            os.fsync(f.fileno())
    finally:
        for f in files:
            f.close()
        for _, h in hw:
            h.close()
    for p in paths:
        os.chmod(p, 0o600)
        for stale in (p + ".state", p + ".log"):
            if os.path.exists(stale):
                os.unlink(stale)

    sources = ["kernel"] + [s for s, _ in hw]
    print(f"pair ID      {pair_id.hex()}")
    print(f"keys         {count:,} x 256-bit")
    if transfer:
        print("mode         transfer, one shared pool (A counts up, B counts down)")
    else:
        print("mode         tunnel, numbered keys (stick A leads, stick B follows)")
    print(f"randomness   {' + '.join(sources)}")
    print(f"passphrase   {'locked' if master else 'NOT LOCKED'}")
    print(f"fingerprint  {digest.hexdigest()[:32]}  (check with: verify)")
    for p, name in zip(paths, "AB"):
        print(f"wrote        {p}  (stick {name})")
    if generated:
        print()
        print(f"PASSPHRASE   {generated}")
        print("Write it down now. It is not stored anywhere and will not be shown again.")


def cmd_passphrase(args):
    """passphrase: print a freshly generated passphrase."""
    if args.words < 5:
        die("use at least 5 words")
    print(generate_passphrase(args.words))


def cmd_verify(args):
    """verify: recompute a new stick's fingerprint.

    The result is compared with the fingerprint that `build` printed. This only
    works before first use, because used keys are wiped.
    """
    with open(args.reservoir, "rb") as f:
        h = read_header(f)
        master = unlock(args, h)
        last = h["count"] - 1
        if stored_is_wiped(f, 0) or stored_is_wiped(f, last):
            die("this stick has already been used, so its fingerprint can no "
                "longer be checked. Verify a stick before its first transfer.")
        digest = hashlib.sha256()
        f.seek(HEADER_SIZE)
        remaining, page = h["count"] * KEY_SIZE, 0
        while remaining:
            n = min(CHUNK, remaining)
            block = f.read(n)
            if len(block) != n:
                die("reservoir is shorter than its header says - do not use it")
            if master:
                block = xor(block, mask(master, h["pair_id"], page, n))
            digest.update(block)
            remaining -= n
            page += n // PAGE
    fingerprint = digest.hexdigest()[:32]
    print(f"pair ID      {h['pair_id'].hex()}")
    print(f"fingerprint  {fingerprint}")
    if args.expect:
        if hmac.compare_digest(fingerprint, args.expect.strip().lower()):
            print("MATCH        this stick holds the keys the builder recorded")
        else:
            die("fingerprint does NOT match - do not use this stick, destroy the pair")


def cmd_info(args):
    """info: show a stick's pair ID, mode, position and keys left.

    Needs no passphrase, so what it shows comes from the unverified header and
    state file. It is for convenience, not for security decisions.
    """
    with open(args.reservoir, "rb") as f:
        h = read_header(f)
        print(f"pair ID       {h['pair_id'].hex()}")
        print(f"keys          {h['count']:,}")
        print(f"passphrase    {'locked' if h['locked'] else 'NOT LOCKED'}")
        if h["transfer"]:
            st = load_transfer_state(f, h, args.reservoir + ".state")
            reserve, warn_at = thresholds(h["count"], args.warn_at)
            left = max(0, h["count"] - st["sent"] - st["peer"] - reserve)
            print(f"mode          transfer, stick {'AB'[h['role']]}")
            print(f"sent          {st['sent']:,}")
            print(f"twin has used {st['peer']:,}  (as seen on received transfers)")
            print(f"keys left     {left:,}  (after a reserve of {reserve:,})")
            if left <= warn_at:
                warn(f"only {left:,} keys left in this pair - build a replacement")
        else:
            index = load_tunnel_index(f, h, args.reservoir + ".state")
            _, warn_at = thresholds(h["count"], args.warn_at)
            left = h["count"] - 1 - index
            who = "leader" if h["role"] == 0 else "follower"
            print(f"mode          tunnel, stick {'AB'[h['role']]} ({who})")
            print(f"current key   {index if index >= 0 else 'none yet'}")
            print(f"keys left     {left:,}")
            if left <= warn_at:
                warn(f"only {left:,} keys left in this pair - build a replacement")


def load_aesgcm():
    """Import AES-GCM from the `cryptography` package.

    Imported only when needed, so that build, verify and tunnel run on the
    Python standard library alone. Gives a clear error if it is missing.
    """
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.exceptions import InvalidTag
    except ImportError:
        die("send and receive need the 'cryptography' package "
            "(pip install cryptography)")
    return AESGCM, InvalidTag


# --------------------------------------------------- transfer log and receipts

def log_file(args):
    """Path of the transfer log: --log if given, else beside the reservoir."""
    return getattr(args, "log", None) or args.reservoir + ".log"


def log_key(master, pair_id):
    """Key that authenticates log lines. None for a stick with no passphrase."""
    if master is None:
        return None
    return hmac.new(master, b"twinusb log v4" + pair_id, hashlib.sha256).digest()


def entry_mac(lkey, entry):
    """HMAC of one log entry, covering everything except its own 'mac' field.
    """
    body = json.dumps({k: v for k, v in entry.items() if k != "mac"}, sort_keys=True)
    return hmac.new(lkey, body.encode(), hashlib.sha256).hexdigest()


def log_event(args, lkey, **entry):
    """Append one line to the transfer log. Never holds keys or the passphrase."""
    if getattr(args, "no_log", False):
        return
    entry = {"t": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **entry}
    if lkey is not None:
        entry["mac"] = entry_mac(lkey, entry)
    line = (json.dumps(entry, sort_keys=True) + "\n").encode()
    try:
        fd = os.open(log_file(args), os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            os.write(fd, line)
        finally:
            os.close(fd)
    except OSError as e:
        warn(f"could not write to the log {log_file(args)}: {e}")


def read_log(args, lkey=None):
    """Return (entries, ignored).

    With a log key, a line is trusted only if its MAC is right. Untrusted
    'failed' lines are kept but flagged, since they carry no authority;
    any other untrusted line is ignored and counted.
    """
    entries, ignored = [], 0
    try:
        with open(log_file(args)) as f:
            lines = f.readlines()
    except OSError:
        return entries, ignored
    for line in lines:
        try:
            e = json.loads(line)
        except ValueError:
            ignored += 1
            continue
        if not isinstance(e, dict) or not isinstance(e.get("event"), str):
            ignored += 1
            continue
        if lkey is not None:
            good = isinstance(e.get("mac"), str) and hmac.compare_digest(
                entry_mac(lkey, e), e["mac"])
            if not good:
                if e["event"] == "failed":
                    e["unverified"] = True
                else:
                    ignored += 1
                    continue
        entries.append(e)
    return entries, ignored


def send_status(entries):
    """Map key number -> status for every send in the log."""
    confirmed = {e.get("key") for e in entries if e["event"] == "confirm"}
    replaced = {e["resend_of"]: e.get("key") for e in entries
                if e["event"] == "send" and e.get("resend_of") is not None}
    status = {}
    for e in entries:
        if e["event"] != "send":
            continue
        k = e.get("key")
        if k in confirmed:
            status[k] = "confirmed"
        elif k in replaced:
            status[k] = f"resent as key {replaced[k]}"
        else:
            status[k] = "awaiting receipt"
    return status


def receipt_value(stick_key, sender_role):
    """What the receiver returns to prove it accepted a transfer."""
    return hmac.new(stick_key, b"twinusb receipt v4" + bytes([sender_role]),
                    hashlib.sha256).digest()


def file_digest(lkey, data):
    """Fingerprint of a file for the log. Keyed, so the log cannot be used to
    test guesses about a file's content (unkeyed only on an unlocked stick)."""
    if lkey is None:
        return hashlib.sha256(data).hexdigest()
    digest = hmac.new(lkey, b"file", hashlib.sha256)
    digest.update(data)  # no second copy of a large file in memory
    return digest.hexdigest()


def safe(text):
    """Make a file name safe to print: no control or escape characters."""
    return "".join(c if c.isprintable() else "?" for c in str(text))


_ASK = object()


# -------------------------- transfer mode: send, resend, receive, confirm, log

def do_send(args, infile, outfile, resend_of=None, master=_ASK):
    """Encrypt one file with the next unused key. Shared by send and resend.

    The order of steps is what makes this safe. First the stick is unlocked,
    which is slow, before taking the lock. Then, under the lock, the next key
    number is chosen, recorded as spent, read, and wiped from the stick. Only
    after that is the file encrypted and written, so a crash can waste a key
    but never reuse one. Last, the send is logged. Returns the key number used.
    """
    AESGCM, _ = load_aesgcm()
    if os.path.getsize(infile) > MAX_TRANSFER:
        die("file is larger than 1 GiB - split it first")
    with open(infile, "rb") as src:
        plaintext = src.read()
    state_path = args.reservoir + ".state"
    with open(args.reservoir, "r+b") as f:
        h = read_header(f)
        if not h["transfer"]:
            die("this is a tunnel-mode reservoir - use the tunnel command")
        if master is _ASK:
            master = unlock(args, h)  # slow step, done before taking the lock
        lkey = log_key(master, h["pair_id"])
        count, role = h["count"], h["role"]
        reserve, warn_at = thresholds(count, args.warn_at)
        with Locked(f):
            st = load_transfer_state(f, h, state_path)
            while True:
                left = count - st["sent"] - st["peer"] - reserve
                if left <= 0:
                    log_event(args, lkey, event="failed", action="send",
                              file=os.path.abspath(infile), reason="no keys left")
                    die("no sending keys left - this pair is finished, "
                        "build a replacement")
                index = st["sent"] if role == 0 else count - 1 - st["sent"]
                # Record the key as spent before touching it, so a crash can
                # waste a key but can never cause one to be used twice.
                st["sent"] += 1
                save_state(state_path, st)
                key = take_key(f, h, master, index)
                if key is not None:
                    break  # a wiped key is skipped, never reused
            wipe_key(f, index)  # gone from the stick before anything is sent
    nonce = os.urandom(12)
    head = MSG_HEADER.pack(MSG_MAGIC, h["pair_id"], index, nonce)
    sealed = AESGCM(transfer_key(key, role)).encrypt(nonce, plaintext, head)
    write_atomic(outfile, head + sealed, private=False)
    entry = dict(event="send", key=index, file=os.path.abspath(infile),
                 out=os.path.abspath(outfile), bytes=len(plaintext),
                 digest=file_digest(lkey, plaintext),
                 # Only a hash of the expected receipt is kept, so reading the
                 # log is not enough to forge one.
                 receipt_sha256=hashlib.sha256(receipt_value(key, role)).hexdigest())
    if resend_of is not None:
        entry["resend_of"] = resend_of
    log_event(args, lkey, **entry)
    print(f"sent with key {index}: {outfile} ({len(head) + len(sealed):,} bytes)")
    if left - 1 <= warn_at:
        warn(f"only {left - 1:,} keys left in this pair - build a replacement")
    return index


def cmd_send(args):
    """send: encrypt a file for the twin stick."""
    do_send(args, args.infile, args.outfile)


def open_log(args):
    """Unlock the stick and read its log. Returns (header, master, log key, entries)."""
    with open(args.reservoir, "rb") as f:
        h = read_header(f)
    if not h["transfer"]:
        die("this is a tunnel-mode reservoir - it has no transfer log")
    master = unlock(args, h)
    lkey = log_key(master, h["pair_id"])
    entries, ignored = read_log(args, lkey)
    if ignored:
        warn(f"{ignored} log line(s) failed verification and were ignored - "
             f"the log may have been altered")
    return h, master, lkey, entries


def cmd_resend(args):
    """resend: send a previously logged file again under a fresh key.

    Looks the original up in the log, trusting only lines whose HMAC verifies,
    and refuses if the file has changed since unless told otherwise. The
    earlier key is never used again.
    """
    h, master, lkey, entries = open_log(args)
    sends = [e for e in entries if e["event"] == "send" and e.get("key") == args.key]
    if not sends:
        die(f"the log has no trusted record of a send with key {args.key}")
    original = sends[-1]
    status = send_status(entries).get(args.key)
    if status != "awaiting receipt" and not args.force:
        die(f"key {args.key} is already {status}. Add --force to send it again anyway")
    infile = original["file"]
    if not os.path.exists(infile):
        die(f"the original file is no longer at {safe(infile)}. "
            f"Use send with the file's new location instead")
    with open(infile, "rb") as src:
        changed = file_digest(lkey, src.read()) != original.get("digest")
    if changed and not args.allow_changed:
        die(f"{safe(infile)} has changed since it was first sent. "
            f"Add --allow-changed to send the current version")
    if lkey is None and not args.outfile:
        # Nothing vouches for the log of an unlocked stick, so it must not be
        # allowed to choose which file gets written.
        die("on an unlocked stick, resend needs --outfile")
    outfile = args.outfile or original.get("out") or infile + ".twin"
    # A resend always uses a fresh key. The old key is never used again.
    new = do_send(args, infile, outfile, resend_of=args.key, master=master)
    print(f"key {args.key} is retired; this transfer replaces it as key {new}")


def cmd_receive(args):
    """receive: decrypt a transfer from the twin stick.

    The key is wiped only after the file has verified and been saved to disk,
    so neither a forgery nor a full disk can cost a real transfer. A replay
    finds its key already gone. On success a receipt is written for the sender.
    """
    AESGCM, InvalidTag = load_aesgcm()
    with open(args.infile, "rb") as src:
        data = src.read(MAX_TRANSFER + 1024)
    source = os.path.abspath(args.infile)
    lkey = None  # known only once the stick is unlocked

    def fail(reason, msg, key=None):
        """Record a refused transfer in the log, then stop."""
        log_event(args, lkey, event="failed", action="receive", key=key,
                  file=source, reason=reason)
        die(msg)

    if len(data) < MSG_HEADER.size + 16:
        fail("not a transfer", "not a Twin USB transfer (too short)")
    head = data[:MSG_HEADER.size]
    magic, pair_id, index, nonce = MSG_HEADER.unpack(head)
    if magic != MSG_MAGIC:
        fail("not a transfer", "not a Twin USB transfer (bad magic)")
    state_path = args.reservoir + ".state"
    replay = (f"key {index} was already used - "
              f"this transfer is a duplicate or a replay")
    with open(args.reservoir, "r+b") as f:
        h = read_header(f)
        if not h["transfer"]:
            die("this is a tunnel-mode reservoir - use the tunnel command")
        if pair_id != h["pair_id"]:
            fail("different pair", "this transfer belongs to a different pair", index)
        if index >= h["count"]:
            fail("key out of range", "key number is outside this pair", index)
        master = unlock(args, h)
        lkey = log_key(master, h["pair_id"])
        count, role = h["count"], h["role"]
        with Locked(f):
            key = take_key(f, h, master, index)
        if key is None:
            fail("duplicate or replay", replay, index)
        try:
            plaintext = AESGCM(transfer_key(key, 1 - role)).decrypt(
                nonce, data[MSG_HEADER.size:], head)
        except InvalidTag:
            # Key is left intact, so a forged file cannot burn a real transfer,
            # and the sender can simply send the same file again.
            fail("integrity check failed",
                 "transfer failed its integrity check - it was altered, corrupted "
                 "or not sent by the twin stick. The key is untouched: ask the "
                 "sender for the file again", index)
        # Save the decrypted file under a private temporary name first, so a
        # full disk cannot cost us the transfer after its key has been wiped.
        folder = os.path.dirname(os.path.abspath(args.outfile))
        fd, tmp = tempfile.mkstemp(dir=folder, prefix=".twinusb-")
        try:
            with os.fdopen(fd, "wb") as out:
                out.write(plaintext)
                out.flush()
                os.fsync(out.fileno())
            with Locked(f):
                if take_key(f, h, master, index) is None:
                    fail("duplicate or replay", replay, index)
                st = load_transfer_state(f, h, state_path)
                wipe_key(f, index)
                seen = count - index if role == 0 else index + 1
                st["peer"] = max(st["peer"], seen)
                save_state(state_path, st)
            os.replace(tmp, args.outfile)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
    # A receipt the sender can check. It proves this stick held the key and
    # accepted the transfer; it reveals nothing about the key or the file.
    receipt_path = args.receipt or args.infile + ".receipt"
    write_atomic(receipt_path, RCP_HEADER.pack(RCP_MAGIC, h["pair_id"], index)
                 + receipt_value(key, 1 - role), private=False)
    log_event(args, lkey, event="receive", key=index, file=source,
              out=os.path.abspath(args.outfile), bytes=len(plaintext))
    print(f"received with key {index}: {args.outfile} ({len(plaintext):,} bytes)")
    print(f"receipt for the sender: {receipt_path}")


def cmd_confirm(args):
    """confirm: check a receipt returned by the other site.

    Compares it with the hash recorded when the file was sent and, if it
    matches, marks that send as confirmed in the log.
    """
    with open(args.receipt, "rb") as src:
        data = src.read(RCP_HEADER.size + 33)
    if len(data) != RCP_HEADER.size + 32:
        die("not a Twin USB receipt")
    magic, pair_id, index = RCP_HEADER.unpack(data[:RCP_HEADER.size])
    h, master, lkey, entries = open_log(args)
    if magic != RCP_MAGIC or pair_id != h["pair_id"]:
        die("this receipt does not belong to this pair")
    sends = [e for e in entries if e["event"] == "send" and e.get("key") == index]
    if not sends:
        die(f"the log has no trusted record of a send with key {index}")
    expected = str(sends[-1].get("receipt_sha256", ""))
    got = hashlib.sha256(data[RCP_HEADER.size:]).hexdigest()
    if not hmac.compare_digest(expected, got):
        die(f"the receipt for key {index} is NOT genuine - treat the transfer "
            f"as undelivered")
    if send_status(entries).get(index) != "confirmed":
        log_event(args, lkey, event="confirm", key=index)
    print(f"key {index} confirmed: {safe(os.path.basename(sends[-1]['file']))} "
          f"was received and verified by the twin stick")


def cmd_log(args):
    """log: print the transfer log as a table.

    --pending and --failed filter it. With --passphrase-file every line's HMAC
    is checked first; without it the output says it is unverified.
    """
    with open(args.reservoir, "rb") as f:
        h = read_header(f)
    lkey = None
    if h["locked"] and args.passphrase_file:
        lkey = log_key(unlock(args, h), h["pair_id"])
    entries, ignored = read_log(args, lkey)
    if h["locked"] and lkey is None:
        print("note: log NOT verified. Add --passphrase-file to check it has "
              "not been altered.\n")
    if ignored:
        warn(f"{ignored} log line(s) failed verification and were ignored - "
             f"the log may have been altered")
    if not entries:
        print(f"no entries in {log_file(args)}")
        return
    status = send_status(entries)
    rows = []
    for e in entries:
        ev, key = e["event"], e.get("key")
        name = safe(os.path.basename(str(e.get("file", ""))) or "-")
        if ev == "send":
            what, state = "sent", status.get(key, "")
            if e.get("resend_of") is not None:
                what = f"resent (was key {e['resend_of']})"
        elif ev == "receive":
            what, state = "received", "ok"
        elif ev == "failed":
            what = f"{safe(e.get('action', ''))} FAILED"
            state = safe(e.get("reason", ""))
            if e.get("unverified"):
                state += " (unverified)"
        else:
            continue  # a confirm line shows as the status of its send
        if args.pending and not (ev == "send" and state == "awaiting receipt"):
            continue
        if args.failed and ev != "failed":
            continue
        rows.append((safe(e.get("t", "")), "-" if key is None else safe(key),
                     what, state, name))
    if not rows:
        print("nothing to show")
        return
    for t, key, what, state, name in rows[-args.last:]:
        print(f"{t}  key {key:>10}  {what:<24} {state:<22} {name}")
    if args.pending:
        print(f"\n{len(rows)} transfer(s) awaiting a receipt. If one did not arrive, "
              f"run: resend <reservoir> <key number>")


# ----------------------------------------------------------------- tunnel mode

def find_wg(args):
    """Locate the `wg` program.

    Searches fixed system folders, not PATH, since PATH can be influenced by
    whoever starts the command. --wg-path overrides the search.
    """
    if args.wg_path:
        return args.wg_path
    for d in WG_DIRS:
        p = os.path.join(d, "wg")
        if os.access(p, os.X_OK):
            return p
    die("cannot find the wg program in the standard locations (use --wg-path)")


def log(msg):
    """Print a timestamped status line. Tunnel mode runs unattended."""
    print(time.strftime("%H:%M:%S"), msg, flush=True)


def tunnel_keys(stick_key):
    """(WireGuard preshared key, message-proof key) for one stick key."""
    psk = hmac.new(stick_key, b"twinusb tunnel psk v4", hashlib.sha256).digest()
    auth = hmac.new(stick_key, b"twinusb tunnel auth v4", hashlib.sha256).digest()
    return psk, auth


def tun_pack(kind, pair_id, index, nonce, auth=None):
    """Build a 77-byte tunnel control message.

    `auth` is the proof key for the key number being discussed. Hello messages
    have none, so their tag is zeros.
    """
    body = TUN_PKT.pack(TUN_MAGIC, kind, pair_id, index, nonce)
    tag = hmac.new(auth, body, hashlib.sha256).digest() if auth else b"\0" * 32
    return body + tag


def tun_unpack(data, pair_id):
    """Parse a tunnel control message.

    Returns None if it is the wrong size, has the wrong magic, or belongs to a
    different pair.
    """
    if len(data) != TUN_PKT.size + 32:
        return None
    body, tag = data[:TUN_PKT.size], data[TUN_PKT.size:]
    magic, kind, pid, index, nonce = TUN_PKT.unpack(body)
    if magic != TUN_MAGIC or pid != pair_id:
        return None
    return kind, index, nonce, body, tag


def tun_ok(auth, body, tag):
    """True if a control message's tag was made with proof key `auth`."""
    return hmac.compare_digest(hmac.new(auth, body, hashlib.sha256).digest(), tag)


def set_psk(args, psk, index):
    """Hand a new preshared key to WireGuard with `wg set`.

    The key is passed on standard input, never on the command line, where other
    users of the machine could see it.
    """
    if args.dry_run:
        log(f"key {index}: would load preshared key with SHA-256 "
            f"{hashlib.sha256(psk).hexdigest()[:16]}")
        return
    subprocess.run(
        [args.wg, "set", args.interface, "peer", args.peer,
         "preshared-key", "/dev/stdin"],
        input=base64.b64encode(psk) + b"\n", check=True,
    )


def load_tunnel_index(f, h, path):
    """Number of the last key this stick has taken, or -1 if none yet."""
    try:
        with open(path) as s:
            index = int(json.load(s)["index"])
        if -1 <= index < h["count"]:
            return index
    except (OSError, ValueError, KeyError, TypeError):
        pass
    index = wiped_run(h["count"], lambda j: stored_is_wiped(f, j)) - 1
    if index >= 0:
        warn(f"state file {path} was missing or damaged; "
             f"position recovered from the stick")
    return index


def parse_addr(text):
    """Split 'host:port' into (host, port)."""
    host, sep, port = text.rpartition(":")
    if not sep or not host or not port.isdigit():
        die(f"address must look like host:port, not {text!r}")
    return host, int(port)


def tunnel_lead(args, f, h, master, sock, state_path):
    """Run the leader side of tunnel mode (stick A). Never returns.

    When it is time for a change, take the next key from the stick and send its
    number to the follower with a proof. Repeat the message every TUN_RETRY
    seconds; after TUN_TRIES attempts give up on that key and try the next one
    later. When a valid confirmation arrives, load the key into WireGuard and
    wait `--every` seconds. Time is measured with a monotonic clock, so the
    wall clock does not matter.
    """
    peer_addr = parse_addr(args.peer_addr)
    count = h["count"]
    _, warn_at = thresholds(count, args.warn_at)
    pending, next_change, last_start = None, time.monotonic(), -1e9
    log(f"leading pair {h['pair_id'].hex()[:8]}: new key every {args.every} s")
    while True:
        now = time.monotonic()
        if pending is None and now >= next_change:
            with Locked(f):
                index = load_tunnel_index(f, h, state_path)
                key = None
                while key is None and index + 1 < count:
                    index += 1
                    # Recorded as spent before it is read: never used twice.
                    save_state(state_path, {"index": index})
                    key = take_key(f, h, master, index)
                if key is not None:
                    wipe_key(f, index)
            if key is None:
                log("ERROR no keys left: the tunnel stays on its last key. "
                    "Replace the pair.")
                next_change = now + args.every
            else:
                psk, auth = tunnel_keys(key)
                nonce = os.urandom(12)
                pending = dict(index=index, psk=psk, auth=auth, nonce=nonce, tries=0,
                               send_at=now,
                               packet=tun_pack(T_PROPOSE, h["pair_id"], index,
                                               nonce, auth))
                last_start = now
        if pending is not None and now >= pending["send_at"]:
            if pending["tries"] >= TUN_TRIES:
                log(f"key {pending['index']}: no confirmation from the follower, "
                    f"giving up on this key")
                pending, next_change = None, now + TUN_BACKOFF
            else:
                try:
                    sock.sendto(pending["packet"], peer_addr)
                except OSError as e:
                    log(f"cannot reach the follower: {e}")
                pending["tries"] += 1
                pending["send_at"] = now + TUN_RETRY
        wake = pending["send_at"] if pending is not None else next_change
        ready, _, _ = select.select([sock], [], [], max(0.0, min(wake - now, 5.0)))
        if not ready:
            continue
        try:
            data, _ = sock.recvfrom(256)
        except OSError:
            continue
        msg = tun_unpack(data, h["pair_id"])
        if msg is None:
            continue
        kind, index, nonce, body, tag = msg
        now = time.monotonic()
        if kind == T_HELLO:
            if pending is None and now - last_start >= HELLO_GAP:
                next_change = now  # follower has just started: give it a key
        elif (kind == T_ACK and pending is not None and index == pending["index"]
              and nonce == pending["nonce"] and tun_ok(pending["auth"], body, tag)):
            set_psk(args, pending["psk"], index)
            left = count - 1 - index
            log(f"key {index} active on both sites ({left:,} left)")
            if left <= warn_at:
                warn(f"only {left:,} keys left in this pair - build a replacement")
            pending, next_change = None, now + args.every


def tunnel_follow(args, f, h, master, sock, state_path):
    """Run the follower side of tunnel mode (stick B). Never returns.

    For each proposal: if it names the key already in use, confirm again and
    change nothing. Otherwise check the proof against this stick's own copy of
    that key and, only if it matches, load the key into WireGuard, wipe it and
    any keys the leader skipped, and confirm. Anything else is ignored and
    costs no keys.
    """
    count = h["count"]
    _, warn_at = thresholds(count, args.warn_at)
    current, current_auth = None, None  # proof key of the key in use, for re-confirming
    log(f"following pair {h['pair_id'].hex()[:8]} on UDP port {sock.getsockname()[1]}")
    if args.peer_addr:
        try:
            sock.sendto(tun_pack(T_HELLO, h["pair_id"], 0, os.urandom(12)),
                        parse_addr(args.peer_addr))
        except OSError as e:
            log(f"could not send hello to the leader: {e}")
    while True:
        try:
            data, addr = sock.recvfrom(256)
        except OSError:
            continue
        msg = tun_unpack(data, h["pair_id"])
        if msg is None or msg[0] != T_PROPOSE:
            continue
        _, index, nonce, body, tag = msg
        if index == current and tun_ok(current_auth, body, tag):
            # The leader missed our confirmation: confirm again, change nothing.
            sock.sendto(tun_pack(T_ACK, h["pair_id"], index, nonce, current_auth), addr)
            continue
        accepted = False
        with Locked(f):
            last = load_tunnel_index(f, h, state_path)
            if last < index < count:
                key = take_key(f, h, master, index)
                if key is not None:
                    psk, auth = tunnel_keys(key)
                    if tun_ok(auth, body, tag):
                        set_psk(args, psk, index)
                        # Wipe this key and any the leader skipped before it.
                        f.seek(HEADER_SIZE + (last + 1) * KEY_SIZE)
                        remaining = (index - last) * KEY_SIZE
                        while remaining:
                            n = min(CHUNK, remaining)
                            f.write(b"\0" * n)
                            remaining -= n
                        f.flush()
                        os.fsync(f.fileno())
                        save_state(state_path, {"index": index})
                        accepted = True
        if not accepted:
            continue  # old, replayed, forged or altered: ignored, nothing spent
        current, current_auth = index, auth
        sock.sendto(tun_pack(T_ACK, h["pair_id"], index, nonce, auth), addr)
        left = count - 1 - index
        log(f"key {index} active ({left:,} left)")
        if left <= warn_at:
            warn(f"only {left:,} keys left in this pair - build a replacement")


def cmd_tunnel(args):
    """tunnel: keep a WireGuard tunnel's preshared key changing.

    Unlocks the stick once, keeping the master key in memory, then runs as
    leader or follower according to which stick this is.
    """
    if args.every < 5:
        die("--every must be at least 5 seconds")
    state_path = args.reservoir + ".state"
    with open(args.reservoir, "r+b") as f:
        h = read_header(f)
        if h["transfer"]:
            die("this is a transfer-mode reservoir - use send/receive")
        master = unlock(args, h)  # held in memory while the command runs
        args.wg = None if args.dry_run else find_wg(args)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        if h["role"] == 0:
            if not args.peer_addr:
                die("stick A leads the tunnel: give the follower's address "
                    "with --peer-addr host:port")
            if args.every < 120:
                warn("WireGuard only applies a new key at its next handshake, about "
                     "every two minutes; changing faster than that adds nothing")
            sock.bind(("0.0.0.0", args.listen or 0))
            tunnel_lead(args, f, h, master, sock, state_path)
        else:
            sock.bind(("0.0.0.0", args.listen or 51821))
            tunnel_follow(args, f, h, master, sock, state_path)


# ---------------------------------------------------------------- command line

def main():
    """Define the command-line interface and run the chosen command."""
    p = argparse.ArgumentParser(description="Twin USB paired key tool")
    sub = p.add_subparsers(dest="cmd", required=True)

    def command(name, text):
        """Add a command whose own --help repeats its one-line description."""
        return sub.add_parser(name, help=text,
                              description=text[0].upper() + text[1:] + ".")

    def key_options(parser):
        """Add the options shared by commands that unlock a stick."""
        parser.add_argument("--passphrase-file",
                            help="file holding the passphrase (readable only "
                                 "by you); otherwise you are prompted")
        parser.add_argument("--allow-unlocked", action="store_true",
                            help="accept a stick built with --no-passphrase")

    def log_options(parser):
        """Add the options shared by commands that use the transfer log."""
        parser.add_argument("--log", metavar="PATH",
                            help="transfer log (default: <reservoir>.log)")
        if parser.prog.split()[-1] in ("send", "resend", "receive"):
            parser.add_argument("--no-log", action="store_true",
                                help="do not record this transfer")

    b = command("build", "write a matched reservoir to two sticks")
    b.add_argument("stick_a", help="folder where stick A is mounted")
    b.add_argument("stick_b", help="folder where stick B is mounted")
    b.add_argument("--size-mb", type=int, default=1024,
                   help="size of the key file in MB (default 1024; "
                        "1 MB holds 32,768 keys)")
    b.add_argument("--mode", choices=["transfer", "tunnel"], default="transfer",
                   help="transfer: one key per file (default). "
                        "tunnel: keys for a WireGuard tunnel")
    b.add_argument("--hwrng", action="append", metavar="PATH",
                   help="hardware random source to mix in (repeatable)")
    b.add_argument("--passphrase-file",
                   help="read the new passphrase from this file")
    b.add_argument("--generate-passphrase", action="store_true",
                   help="create a six-word passphrase and show it once")
    b.add_argument("--no-passphrase", action="store_true",
                   help="build an UNLOCKED pair (not recommended)")
    b.add_argument("--kdf-cost", type=int, default=KDF_DEFAULT,
                   help="scrypt cost as log2(N); higher is slower to guess")
    b.add_argument("--force", action="store_true",
                   help="overwrite a key file already on the sticks")
    b.set_defaults(func=cmd_build)

    g = command("passphrase", "print a random made-up-word passphrase")
    g.add_argument("--words", type=int, default=6,
                   help="number of words (default 6, minimum 5)")
    g.set_defaults(func=cmd_passphrase)

    v = command("verify", "print a new stick's fingerprint")
    v.add_argument("reservoir", help="path to reservoir.bin on the stick")
    v.add_argument("--expect", metavar="FINGERPRINT",
                   help="fail unless the fingerprint matches this value")
    key_options(v)
    v.set_defaults(func=cmd_verify)

    i = command("info", "show reservoir details and keys left")
    i.add_argument("reservoir", help="path to reservoir.bin on the stick")
    i.add_argument("--warn-at", type=int, default=WARN_AT,
                   help="warn when this many keys or fewer remain")
    i.set_defaults(func=cmd_info)

    s = command("send", "encrypt a file with the next key")
    s.add_argument("reservoir", help="path to reservoir.bin on the stick")
    s.add_argument("infile", help="file to encrypt")
    s.add_argument("outfile", help="where to write the encrypted file")
    s.add_argument("--warn-at", type=int, default=WARN_AT,
                   help="warn when this many keys or fewer remain")
    key_options(s)
    log_options(s)
    s.set_defaults(func=cmd_send)

    rs = command("resend", "send a logged file again with a fresh key")
    rs.add_argument("reservoir", help="path to reservoir.bin on the stick")
    rs.add_argument("key", type=int, help="key number of the original send")
    rs.add_argument("--outfile", help="where to write the new encrypted file "
                                      "(default: same place as before)")
    rs.add_argument("--allow-changed", action="store_true",
                    help="send the file even if it has changed since")
    rs.add_argument("--force", action="store_true",
                    help="resend even if already confirmed or resent")
    rs.add_argument("--warn-at", type=int, default=WARN_AT,
                    help="warn when this many keys or fewer remain")
    key_options(rs)
    log_options(rs)
    rs.set_defaults(func=cmd_resend)

    cf = command("confirm", "check a receipt returned by the other site")
    cf.add_argument("reservoir", help="path to reservoir.bin on the stick")
    cf.add_argument("receipt", help="receipt file returned by the other site")
    key_options(cf)
    log_options(cf)
    cf.set_defaults(func=cmd_confirm)

    lg = command("log", "show the transfer log")
    lg.add_argument("reservoir", help="path to reservoir.bin on the stick")
    lg.add_argument("--pending", action="store_true",
                    help="only sends that have no receipt yet")
    lg.add_argument("--failed", action="store_true", help="only failures")
    lg.add_argument("--last", type=int, default=50, help="how many lines to show")
    lg.add_argument("--passphrase-file",
                    help="verify that the log has not been altered")
    log_options(lg)
    lg.set_defaults(func=cmd_log)

    rc = command("receive", "decrypt a received transfer")
    rc.add_argument("reservoir", help="path to reservoir.bin on the stick")
    rc.add_argument("infile", help="encrypted file from the other site")
    rc.add_argument("outfile", help="where to write the decrypted file")
    rc.add_argument("--receipt", metavar="PATH",
                    help="where to write the receipt (default: <infile>.receipt)")
    key_options(rc)
    log_options(rc)
    rc.set_defaults(func=cmd_receive)

    t = command("tunnel", "keep a WireGuard tunnel's key changing")
    t.add_argument("reservoir", help="path to reservoir.bin on the stick")
    t.add_argument("interface", help="WireGuard interface, for example wg0")
    t.add_argument("peer", help="the other site's WireGuard public key")
    t.add_argument("--peer-addr", metavar="HOST:PORT",
                   help="where the other site's tunnel command listens "
                        "(required on stick A)")
    t.add_argument("--listen", type=int, metavar="PORT",
                   help="UDP port for control messages (follower default 51821)")
    t.add_argument("--every", type=int, default=3600,
                   help="leader: seconds between key changes")
    t.add_argument("--warn-at", type=int, default=WARN_AT,
                   help="warn when this many keys or fewer remain")
    t.add_argument("--dry-run", action="store_true",
                   help="show what would be loaded without calling wg")
    t.add_argument("--wg-path", help="full path to the wg program")
    key_options(t)
    t.set_defaults(func=cmd_tunnel)

    args = p.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
