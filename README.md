# Twin USB

Encryption for a link between two sites that uses **no public-key cryptography at all**. Two USB sticks are loaded with the same block of random keys on an offline computer. Every key is used once, then wiped.

> **Status: experimental.** This is a working prototype with two self-reviews and automated tests. It has **not** been independently audited. Do not rely on it to protect important data. See [SECURITY.md](SECURITY.md).

## Contents

- [Why](#why)
- [How it works](#how-it-works)
- [Two modes](#two-modes)
- [Quick start](#quick-start)
- [If a transfer goes missing](#if-a-transfer-goes-missing)
- [What it protects against, and what it does not](#what-it-protects-against-and-what-it-does-not)
- [Documentation](#documentation)
- [Testing](#testing)
- [How this project was made](#how-this-project-was-made)

## Why

Almost all encryption today starts with two computers agreeing on a key across the network, using RSA, elliptic curves or one of the new post-quantum algorithms. Each of those rests on a maths problem staying hard. Twin USB skips that step: the keys are put on both sticks before the sticks ever leave the room, so there is no key exchange to attack, now or later.

Twin USB is an extra layer. It is not a replacement for moving to the NIST post-quantum standards, which is what government guidance asks organisations to do.

## How it works

```mermaid
flowchart LR
    B[Offline build machine] -->|same random keys| A1[Stick A]
    B -->|same random keys| B1[Stick B]
    A1 --> SA[Site A]
    B1 -->|carried or shipped under seal| SB[Site B]
    SA <-->|encrypted data + key NUMBER only| SB
```

1. **Build** a pair on a machine with no network connection. The tool writes the same keys to two sticks and locks them with a passphrase.
2. **Hand over** the second stick under seal, following the [handover guide](docs/HANDOVER.md). The passphrase travels by a different route.
3. **Use** the pair. Only a key's *number* ever crosses the network. The key itself never does.

## Two modes

| Mode | What it does | How the two sites agree on a key |
|---|---|---|
| **Transfer** | Encrypts one file per key. Move the result any way you like. | The key number travels in the file's header. |
| **Tunnel** | Keeps a WireGuard tunnel's preshared key changing. | One site sends the other the next key number with a proof made from that key. |

Neither mode uses a clock, so the two machines' clocks never need to agree.

## Quick start

Needs Linux or macOS and Python 3.8+. `send` and `receive` also need `pip install -r requirements.txt`.

To try it with no sticks at all, use two folders:

```bash
mkdir a b
./twinusb.py build a b --size-mb 1 --generate-passphrase
#   -> prints a fingerprint and a six-word passphrase (shown once)
echo "the passphrase it printed" > pass.txt && chmod 600 pass.txt

echo "hello" > note.txt
./twinusb.py send    a/reservoir.bin note.txt note.twin --passphrase-file pass.txt
./twinusb.py receive b/reservoir.bin note.twin got.txt --passphrase-file pass.txt
```

With real sticks, build on an offline machine with both mounted, then check the second stick at the other site before first use:

```bash
./twinusb.py build /mnt/stickA /mnt/stickB --generate-passphrase
./twinusb.py verify /mnt/stick/reservoir.bin --passphrase-file pass.txt --expect <fingerprint>
./twinusb.py info /mnt/stick/reservoir.bin        # how many keys are left
```

Tunnel mode (build with `--mode tunnel`; stick A leads, stick B follows):

```bash
siteB$ sudo ./twinusb.py tunnel /mnt/stick/reservoir.bin wg0 <A-public-key> \
           --listen 51821 --passphrase-file /root/twinusb.pass
siteA$ sudo ./twinusb.py tunnel /mnt/stick/reservoir.bin wg0 <B-public-key> \
           --peer-addr siteB.example:51821 --every 3600 --passphrase-file /root/twinusb.pass
```

A 64 GB pair holds about 2 billion 256-bit keys. A warning appears when fewer than 1,000,000 remain.

## If a transfer goes missing

Every send, receive and refused transfer is written to a log beside the stick's key file. Receiving a file also produces a small receipt to hand back to the sender.

```bash
# Sender: check the receipt the other site returned
./twinusb.py confirm /mnt/stick/reservoir.bin report.pdf.twin.receipt --passphrase-file pass.txt

# Sender: what has no receipt yet?
./twinusb.py log /mnt/stick/reservoir.bin --pending --passphrase-file pass.txt

# Sender: send one of those again (always with a fresh key)
./twinusb.py resend /mnt/stick/reservoir.bin 17 --passphrase-file pass.txt

# Either site: what was refused, and why?
./twinusb.py log /mnt/stick/reservoir.bin --failed --passphrase-file pass.txt
```

If a file was only damaged on the way, the receiver's key is untouched, so delivering the same `.twin` file again also works. The log never holds keys or the passphrase, and each line is authenticated so that a forged line is ignored. It does record file names and times; use `--log PATH` to keep it elsewhere or `--no-log` to record nothing.

## What it protects against, and what it does not

**Unaffected by:** a break of RSA or elliptic curves, a flaw in a post-quantum algorithm, recorded traffic being decrypted years later, a compromised certificate authority or key server.

**Still depends on:** AES-256 and the SHA-2/SHA-3 hash families.

**Does not protect against:** a compromised computer at either end, a stolen stick together with its passphrase, an insider, bugs in this software, or an observer learning that two sites communicate, how often and how much.

## Documentation

| Read this | For |
|---|---|
| [docs/USAGE.md](docs/USAGE.md) | Every command and option |
| [docs/HANDOVER.md](docs/HANDOVER.md) | Getting the second stick to the other site safely |
| [docs/CODE-TOUR.md](docs/CODE-TOUR.md) | A walk through the code for first-time readers |
| [DESIGN.md](DESIGN.md) | Why it is built this way, and the threat model |
| [SECURITY.md](SECURITY.md) | Status, the flaws found so far, and what is untested |
| [CONTRIBUTING.md](CONTRIBUTING.md) | How to help, especially by trying to break it |
| [CHANGELOG.md](CHANGELOG.md) | How the design changed, version by version |

Repository layout:

```
twinusb.py          the whole tool, one file
requirements.txt    the one outside package (for send and receive)
docs/               usage, handover guide, code tour
tests/              three test scripts and their helpers
```

## Testing

```bash
./tests/test_transfer.sh        # about 2 minutes, no root needed
./tests/test_log_attacks.sh     # under a minute: attacks on the log and receipts
sudo ./tests/tunnel_live.sh     # about 6 minutes, real WireGuard tunnel between two network namespaces
```

See [tests/README.md](tests/README.md) for what each needs. What the tests cover, and what has **not** been tested (kernel WireGuard, physical USB sticks, two separate machines), is listed in [SECURITY.md](SECURITY.md).

## How this project was made

Twin USB was designed and directed by [Joshua Taniwha](https://www.linkedin.com/in/joshua-taniwha). Two self-reviews found ten flaws between them, four of them serious; each was fixed and its attack re-run. The record is in [SECURITY.md](SECURITY.md).

## Licence

MIT. See [LICENSE](LICENSE).
