# Security status

**Twin USB is experimental and has not been independently audited.** Do not use it to protect important data. A new encryption tool should be treated as unproven until people other than its authors have examined it.

The two reviews below were carried out by the project itself, not by an outside party, so they are self-reviews, not an audit.

## Reporting a problem

Message Joshua Taniwha on LinkedIn: https://www.linkedin.com/in/joshua-taniwha. Please include steps to reproduce. Public issues are fine for anything that does not put users at risk.

## First self-review, December 2026

An earlier version (format v2) was reviewed line by line and the suspected weaknesses were attacked directly. Four were serious. Each was fixed, and the same attack was re-run against the fix.

| # | Finding in the earlier version | Demonstrated by | Fix | Re-test |
|---|---|---|---|---|
| 1 | No file locking: simultaneous sends could take the same key. With the fixed nonce then in use, that exposes both files. | 72 parallel sends produced two files under key 0. | Exclusive lock around all key-state changes. | 40 parallel sends use 40 different keys. |
| 2 | Header protected only by a public checksum. Anyone handling a stick could switch its role, or clear the "locked" flag so the tool used the stored bytes as keys. | A transfer was decrypted using only a copy of the stick, with no passphrase. | Header HMAC under the passphrase key. Unlocked sticks refused unless explicitly allowed. | Both edits are refused. |
| 3 | A fixed nonce made any key reuse catastrophic, for example after restoring a stick from a backup. | Design analysis. | Random nonce per transfer; separate AES keys per direction. | A restored stick repeats the key number but not the nonce. |
| 4 | Tunnel mode chose keys by the clock. One wrong clock reading wiped keys permanently. | A clock pushed 5.5 hours ahead destroyed 20,001 of 32,768 keys. | Clock-based mode removed. Keys are now chosen by number, agreed in an authenticated exchange. | Works with clocks three days apart. |

Smaller fixes from the same review: decrypted files are created private to their owner; passphrases under 16 characters are refused; the passphrase can no longer be passed in an environment variable; a passphrase file readable by other users is refused; a lost state file is rebuilt from the stick; the receiving end can check the build fingerprint (`verify`); the tool warns if the build machine has a live network interface.

## Second self-review: log, receipts and resend

The log, receipt and resend features were added after the first review and then reviewed the same way. Six attacks worked against their first version. All six were fixed and are now a regression test.

| # | Finding in the first version | Demonstrated by | Fix |
|---|---|---|---|
| 5 | `resend` trusted the log. Someone able to write to the log could add a line and have the operator's next resend overwrite a file of their choosing. | A forged line caused another file to be overwritten. | Every log line carries an HMAC under a key derived from the passphrase. Lines that fail it are ignored. |
| 6 | The sender's log stored the expected receipt, so reading the log was enough to forge one. | A transfer that never arrived was marked confirmed. | Only a hash of the expected receipt is stored. |
| 7 | The log stored a plain SHA-256 of each file, letting a reader test guesses about its content. | Guessing a short file's content matched the stored hash. | The file fingerprint is keyed. |
| 8 | The receipt was written through a link planted in the incoming folder. | Another file was destroyed. | Receipts and encrypted files are written to a new file and renamed into place; links are replaced, not followed. |
| 9 | A hostile file name put terminal control codes into the `log` display. | An escape character reached the terminal. | Names are stripped of control characters before printing. |
| 10 | A fake "confirm" line hid a transfer that never arrived. | The lost transfer disappeared from `log --pending`. | Covered by the fix for finding 5, when the log is viewed with the passphrase. |

Limits that remain: deleting lines from the log is not detected; `log` shown without `--passphrase-file` is unverified and says so; on a stick with no passphrase nothing can vouch for the log, so `resend` there requires an explicit output path.

## What the automated tests cover

`tests/test_transfer.sh` (46 checks): round trips in both directions, out-of-order delivery, replay, one-bit tampering, reflection, wrong passphrase, the first four findings where they apply to transfers, state recovery, the low-key warning and the hard stop, plus normal use of the transfer log, receipts and resending.

`tests/test_log_attacks.sh` (6 checks): findings 5 to 10 above.

`tests/tunnel_live.sh` (28 checks): a real WireGuard tunnel (wireguard-go) between two network namespaces, with keys read from two disk images mounted as separate sticks. Covers agreement on key numbers, a lost confirmation, a 30-second control-channel outage, forged and replayed control messages, clocks three days apart, 150 seconds of continuous traffic across 15 key changes, and wiping of used keys.

## What has not been tested

- Kernel WireGuard (only the userspace implementation).
- Physical USB sticks and FAT/exFAT filesystems (the virtual sticks used ext4).
- Two physically separate machines.
- A hardware random source.
- Sustained high-rate use, very large pairs, or power loss during a write.
- macOS, although the code is intended to run there.

## Risks that remain by design

See "Known limitations" in [DESIGN.md](DESIGN.md): unreliable wiping on flash, the danger of copying or restoring a stick, key material in process memory, and dependence on AES-256 and the SHA hash families.

## Dependencies

`send` and `receive` use the `cryptography` package for AES-256-GCM. Everything else is the Python standard library. Tested with `cryptography` 50.0.1.
