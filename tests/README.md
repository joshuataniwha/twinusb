# Tests

Three scripts. Each prints one `PASS` or `FAIL` line per check and a `RESULT` line at the end, and exits with an error if anything failed. They create their own temporary folders and remove them afterwards.

| Script | Checks | Time | Needs |
|---|---|---|---|
| `test_transfer.sh` | 46 | about 2 minutes | Python 3.8+, the `cryptography` package |
| `test_log_attacks.sh` | 6 | under a minute | the same |
| `tunnel_live.sh` | 28 | about 6 minutes | root on Linux, `wireguard-go`, `wireguard-tools`, `iproute2`, `e2fsprogs`; `faketime` for the clock test |

## test_transfer.sh

Uses two folders as stand-ins for sticks. Covers normal use in both directions, then every way a transfer should be refused: replayed, altered by one bit, reflected back to its sender, wrong passphrase. It re-runs the attacks from the first self-review (simultaneous sends, an edited header, a stick restored from a copy), and checks the low-key warning, the hard stop, and the log, receipt and resend commands.

## test_log_attacks.sh

The six attacks from the second self-review, each of which worked against the first version of the log and receipt features. A `PASS` here means the attack was blocked.

## tunnel_live.sh

Builds a small private network inside one machine: two network namespaces stand in for the two sites, and two disk images mounted on loop devices stand in for the sticks. A real WireGuard tunnel (the userspace `wireguard-go`) runs between them. The script then checks that both sites agree on key numbers, and what happens when a confirmation is lost, the control channel is cut for 30 seconds, messages are forged or replayed, and one site's clock is set three days ahead.

It needs root because it creates network namespaces and mounts disk images. It creates `/mnt/stickA` and `/mnt/stickB` and uses `/dev/loop1` and `/dev/loop2`; do not run it on a machine where those are in use.

`relay.py` is a helper for this test. It sits between the two sites so the test can drop or replay control messages. `check_log.py` is a helper for `test_transfer.sh` that checks the log is well formed and contains no secrets.

## What these tests do not show

They do not show that the design is sound. They show that the code does what the design says in the situations someone thought to try. See "What has not been tested" in [SECURITY.md](../SECURITY.md).
