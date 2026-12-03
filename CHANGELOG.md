# Changelog

This records how the design changed and why. Pairs built with one format version do not work with another; rebuild them.

## Format v4 (December 2026)

- **Tunnel mode no longer uses clocks.** The two sites now agree on a key by number in a short authenticated exchange. The earlier version picked keys by the time of day, which broke if clocks drifted and could wipe keys permanently after one wrong clock reading.
- **Transfer log, receipts and resend.** Each send and receive is logged; the receiver returns a receipt; `log --pending` shows what is unconfirmed; `resend` sends a file again under a fresh key.
- **Second self-review** of those features found six flaws, all fixed: log lines are now authenticated, receipts cannot be forged from the log, the file fingerprint in the log is keyed, output files are no longer written through planted links, and file names are cleaned before display.
- Every function documented; every command and option has help text.

## Format v3 (December 2026)

- **First self-review** found four serious flaws, all fixed: file locking so simultaneous sends cannot share a key; an authenticated header so a stick's settings cannot be edited; a random nonce per transfer so an accidental key reuse does not expose files; and a guard on clock jumps in the tunnel mode of that time.
- **Shared key pool.** Stick A counts up from the first key and stick B counts down from the last, with a warning at 1,000,000 keys left and a hard stop at a 10,000-key reserve.
- `verify` command so the receiving site can check the build fingerprint.
- Passphrases under 16 characters refused; passphrase no longer accepted from an environment variable; decrypted files created private to their owner.

## Format v2 (November 2026)

- Passphrase lock: the stored keys are masked with a key derived from the passphrase.
- Hardware random sources can be mixed in at build time.
- Built-in passphrase generator.
- Transfer mode added: `send` and `receive`, one key per file, with the key number in the file header. Sticks used alternating keys in this version.

## Format v1 (November 2026)

- First version. One command to build a matched pair and one to rotate a WireGuard preshared key on a timer.
