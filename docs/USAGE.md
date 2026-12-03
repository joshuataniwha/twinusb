# Command reference

Every command is `./twinusb.py <command> ...`. Add `--help` to any of them for the same information in the terminal.

Most commands take the path to `reservoir.bin`, the key file on the stick. Commands that use keys need the passphrase, either from `--passphrase-file FILE` (a file only you can read) or typed at a prompt.

| Command | What it does | Needs passphrase |
|---|---|---|
| [`build`](#build) | Create a new pair on two sticks | Sets it |
| [`passphrase`](#passphrase) | Print a random passphrase | No |
| [`verify`](#verify) | Check a new stick's fingerprint | Yes |
| [`info`](#info) | Show mode, position and keys left | No |
| [`send`](#send) | Encrypt a file | Yes |
| [`receive`](#receive) | Decrypt a file and write a receipt | Yes |
| [`confirm`](#confirm) | Check a receipt from the other site | Yes |
| [`log`](#log) | Show the transfer log | Optional |
| [`resend`](#resend) | Send a logged file again with a fresh key | Yes |
| [`tunnel`](#tunnel) | Keep a WireGuard tunnel's key changing | Yes |

## build

```
twinusb.py build STICK_A STICK_B [options]
```

Writes the same random keys to two mounted sticks. Run it on a machine with no network connection. The tool warns if it sees a live network interface.

| Option | Meaning |
|---|---|
| `--size-mb N` | Size of the key file. Default 1024. Each MB holds 32,768 keys, so about 59,000 on a 64 GB stick gives roughly 1.9 billion. |
| `--mode transfer` or `tunnel` | What the pair is for. Default `transfer`. A pair cannot do both. |
| `--generate-passphrase` | Create a six-word passphrase and show it once. Recommended. |
| `--passphrase-file FILE` | Use the passphrase in this file. Must be at least 16 characters. |
| `--no-passphrase` | Build an unlocked pair. Anyone who copies a stick has the keys. Every later command then needs `--allow-unlocked`. |
| `--hwrng PATH` | Mix in a hardware random source, for example `/dev/hwrng`. Can be given more than once. |
| `--kdf-cost N` | How expensive passphrase guessing is, from 14 to 22. Default 17 (about 128 MB of memory and half a second per unlock). |
| `--force` | Overwrite a key file already on the sticks. Also deletes their old state and log. |

It prints the pair ID and a **fingerprint**. Send both to the other site by a route other than the stick, so they can run `verify`.

## passphrase

```
twinusb.py passphrase [--words N]
```

Prints a passphrase of made-up, pronounceable words such as `mukoze ludage fopuzo finafe rogisa zeroke`. Six words (the default) carry about 112 bits. The minimum is five.

## verify

```
twinusb.py verify RESERVOIR [--expect FINGERPRINT] [--passphrase-file FILE]
```

Recomputes the fingerprint of a stick that has not been used yet. With `--expect`, it prints `MATCH` or fails. Once any key has been used the fingerprint can no longer be checked, so do this on arrival.

## info

```
twinusb.py info RESERVOIR [--warn-at N]
```

Shows the pair ID, whether the stick is locked, its mode, how many keys it has used, how many it has seen its twin use, and how many are left. It needs no passphrase, so treat it as a convenience and not as proof of anything.

## send

```
twinusb.py send RESERVOIR INFILE OUTFILE [options]
```

Encrypts `INFILE` with the next unused key and writes `OUTFILE`. Move `OUTFILE` to the other site any way you like. Files are limited to 1 GiB.

| Option | Meaning |
|---|---|
| `--warn-at N` | Warn when this many keys or fewer remain. Default 1,000,000. |
| `--log PATH` | Write the log somewhere other than beside the key file. |
| `--no-log` | Do not record this transfer. It then cannot be confirmed or resent by number. |

Sending stops when only the safety reserve of 10,000 keys is left.

## receive

```
twinusb.py receive RESERVOIR INFILE OUTFILE [options]
```

Decrypts a file from the twin stick. It also writes a 64-byte **receipt**, by default `INFILE.receipt`, for you to return to the sender.

| Option | Meaning |
|---|---|
| `--receipt PATH` | Where to write the receipt. |
| `--log PATH`, `--no-log` | As for `send`. |

A transfer is refused if it was altered, if it has been received before, or if it belongs to a different pair. A refusal for damage leaves the key untouched, so the same encrypted file can simply be delivered again.

## confirm

```
twinusb.py confirm RESERVOIR RECEIPT [--passphrase-file FILE]
```

Run by the sender. Checks a receipt against the record made when the file was sent and marks that transfer as confirmed. A forged receipt is rejected.

## log

```
twinusb.py log RESERVOIR [--pending] [--failed] [--last N] [--passphrase-file FILE]
```

Prints the transfer log, one line per event.

| Option | Meaning |
|---|---|
| `--pending` | Only sends that have no receipt yet. |
| `--failed` | Only refused transfers, with the reason. |
| `--last N` | How many lines to show. Default 50. |
| `--passphrase-file FILE` | Verify every line before showing it. Without this the output is marked "NOT verified". |

## resend

```
twinusb.py resend RESERVOIR KEY_NUMBER [options]
```

Finds the send with that key number in the log and encrypts the original file again under a **fresh** key. The old key is never used again.

| Option | Meaning |
|---|---|
| `--outfile PATH` | Where to write the new encrypted file. Default: the same place as before. Required on an unlocked stick. |
| `--allow-changed` | Send the file even though it has changed since it was first sent. |
| `--force` | Resend something that is already confirmed or already resent. |

## tunnel

```
twinusb.py tunnel RESERVOIR INTERFACE PEER_PUBLIC_KEY [options]
```

Runs until stopped. Needs a pair built with `--mode tunnel`, a working WireGuard interface, and root. Start it at both sites. Stick A leads and decides when keys change. Stick B follows.

| Option | Meaning |
|---|---|
| `--peer-addr HOST:PORT` | Where the other site's `tunnel` command listens. Required on stick A. Optional on stick B, where it lets the follower ask for a key at start-up. |
| `--listen PORT` | UDP port for control messages. The follower's default is 51821. |
| `--every SECONDS` | Leader only: time between key changes. Default 3600. WireGuard applies a new key at its next handshake, about every two minutes, so shorter than 120 adds nothing. |
| `--warn-at N` | Warn when this many keys or fewer remain. |
| `--dry-run` | Print what would be loaded without calling `wg`. |
| `--wg-path PATH` | Full path to the `wg` program if it is not in a standard location. |

The control messages carry only key numbers and proofs, never keys. They use IPv4 and need the follower's UDP port to be reachable from the leader.

## Files the tool creates

| File | Where | What it is |
|---|---|---|
| `reservoir.bin` | On each stick | The keys. Never copy or back it up. |
| `reservoir.bin.state` | Beside it | This stick's position. Rebuilt from the stick if lost. |
| `reservoir.bin.log` | Beside it, or `--log` | The transfer log. |
| `*.receipt` | Beside each received file | Proof of delivery to return to the sender. |
