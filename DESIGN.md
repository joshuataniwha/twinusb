# Twin USB design

This document explains what Twin USB is trying to do, the decisions behind it, and where it can fail. The exact byte layouts are in the comment block at the top of `twinusb.py`.

## Goal

Protect data moving between exactly two sites without relying on any public-key algorithm, so that a break of RSA, elliptic curves or a post-quantum scheme has no effect on the link.

## Non-goals

- Protecting more than two parties with one pair. Each link needs its own pair.
- Protecting a computer that is already compromised.
- Hiding the fact that two sites communicate, or how much.
- Information-theoretic ("unbreakable") security. Twin USB depends on AES-256 and SHA-2/SHA-3. A one-time-pad mode was considered and is listed under future work.

## The key reservoir

A pair is two files, one per stick, each holding the same sequence of random 256-bit keys. A 64 GB stick holds about 2 billion.

- **Randomness.** Each byte is the XOR of the operating system's generator and any hardware sources given with `--hwrng`. The result is at least as unpredictable as the best single source.
- **Passphrase lock.** The key area is stored XORed with a mask derived from the passphrase (scrypt, then SHAKE-256 per 4 KB page). A copied stick is noise without the passphrase.
- **Authenticated header.** The header carries an HMAC under the passphrase key, so its settings (which stick is A or B, which mode, how many keys) cannot be changed without the passphrase.
- **Unlocked sticks are refused by default.** If the "locked" flag is cleared, the tool stops unless `--allow-unlocked` is given. This closes a downgrade attack found in the self-review.
- **Fingerprint.** `build` prints a hash of the raw keys. `verify` recomputes it on the receiving stick before first use.

## Transfer mode

One key encrypts one file.

- **Shared pool.** Stick A takes keys from the first one upward, stick B from the last one downward. A one-way link can use nearly the whole pool, and the two sticks cannot pick the same key until they meet.
- **Not meeting in the middle.** Each stick tracks its own position and the highest position it has seen from its twin. Sending warns at 1,000,000 keys left and stops at a 10,000-key reserve.
- **The key number travels in the clear** in the file header, so the receiver knows which key to use. No clock is involved.
- **Cipher.** AES-256-GCM. The AES key is `HMAC-SHA-256(stick key, label || sender)`, so the two directions never share a key even if they did collide. The header is authenticated.
- **Random nonce.** Each key is meant to be used once, which would allow a fixed nonce. A random nonce is used anyway so that an accidental key reuse (for example a stick restored from a backup) does not expose the files.
- **Wipe before send.** The sender records the key as spent and wipes it from the stick before writing the encrypted file. A crash can waste a key but cannot cause one to be used twice.
- **Replay and forgery.** The receiver wipes a key only after the transfer verifies. A replay finds the key gone. A forgery fails verification and leaves the key intact, so it cannot burn a real transfer.
- **Locking.** Every operation that reads or changes key state holds an exclusive file lock.

### Log, receipts and resending

Transfer mode has no live connection between the sites, so the sender cannot know by itself whether a file arrived. Three small pieces cover that:

- **Log.** Every send, receive and refusal appends one JSON line to `<reservoir>.log`: time, key number, file names, size, outcome. It holds no keys and no passphrase. Each line carries an HMAC under a key derived from the passphrase, and `resend` and `confirm` ignore any line that fails it, so write access to the log does not let someone steer the tool. Deleting lines is not detected. The log does reveal file names and timing to anyone who can read it, so it can be moved with `--log` or turned off with `--no-log`.
- **Receipt.** On a successful receive, the receiver writes a 64-byte receipt containing `HMAC-SHA-256(stick key, receipt label || sender)`. The sender computed the same value when it sent and kept only its hash in the log, so `confirm` can check the receipt even though the stick key itself is gone, and reading the log is not enough to forge one. A receipt proves the twin stick held the key and accepted the transfer. It reveals nothing about the key or the file.
- **Resend.** `resend <key number>` reads the original file's location from the log and encrypts it again under a **fresh** key. The earlier key is never reused. If the file has changed since, resend stops unless told to continue. The fingerprint used for that check is keyed, so it cannot be used to test guesses about a file's content.

Two failure cases behave differently:

- *Damaged in transit:* the receiver refuses the file and leaves its key intact, so delivering the same encrypted file again works.
- *Lost entirely:* the sender has no receipt, sees the send under `log --pending`, and uses `resend`.

Receipts and encrypted files are written to a new file and renamed into place, so a link planted in an incoming or outgoing folder is replaced, not followed.

## Tunnel mode

Keeps a WireGuard preshared key changing. WireGuard's handshake uses an elliptic curve; the preshared key is WireGuard's own mechanism for staying secure if that curve is broken.

WireGuard's handshake has no field to carry a key number, so the two sites agree on it in a small exchange of their own:

1. The leader (stick A) decides it is time, using elapsed time on its own machine only.
2. It takes the next key, wipes it from its stick, and sends `PROPOSE(key number, nonce, proof)`, where the proof is an HMAC under a key derived from that stick key.
3. The follower (stick B) reads the same key from its own stick and checks the proof. If it holds, the follower loads the WireGuard key, wipes the stick key and any the leader skipped, and replies `CONFIRM`.
4. The leader verifies the confirmation and loads the WireGuard key.

Properties:

- **No clocks.** Tested with the two sites' clocks three days apart.
- **Lost messages.** The leader retries. If the confirmation was lost, the follower confirms again without changing anything. If nothing gets through, the leader abandons that key and proposes the next one later. The running WireGuard session carries on meanwhile.
- **Forged or replayed proposals** are ignored and cost no keys.
- **Separate values.** The WireGuard key and the proof key are derived from the stick key with different labels, so the proof never reveals the tunnel key.
- **When keys run out,** the tunnel stays on its last key and logs an error. This was chosen over shutting the tunnel down; it is a judgement call that some users may want reversed.

A key change takes effect at WireGuard's next handshake, about every two minutes, so changing more often than that adds nothing.

## Threat model

| Attacker can... | Outcome |
|---|---|
| Record all traffic and later break RSA, elliptic curves or a post-quantum scheme | No effect. No key exchange was ever sent. |
| Alter, replay or forge transfers or control messages | Rejected. No keys are lost. |
| Copy a stick in transit, without the passphrase | Gets noise. Tamper-evident packaging is meant to reveal the attempt. |
| Edit a stick's header in transit | Detected on first use (locked sticks). |
| Copy a stick **and** obtain the passphrase | Can read everything sent with unused keys. This is the central risk; see the handover guide. |
| Seize a stick after use | Should not recover used keys, but see "flash wiping" below. |
| Compromise either computer | Reads data before encryption and can read the stick. Out of scope. |
| Break AES-256 or the hash functions | Breaks Twin USB. |
| Watch the network | Learns that the sites communicate, when, and how much. |

## Known limitations

- **Flash wiping is unreliable.** USB flash controllers may keep old copies of overwritten data. The passphrase mask still covers any leftovers.
- **Never copy or restore a stick.** A restored stick hands out keys that were already used. The random nonce keeps files confidential, but replay protection for those keys is lost.
- **USB filesystems ignore file permissions.** Mount sticks so only the service account can read them.
- **Key material passes through ordinary process memory** and cannot be scrubbed from Python. Disable swap and core dumps on machines that run it.
- **Each transfer derives the passphrase key again** (about half a second). High-rate links would need a long-running service.
- **Transfers are held in memory** and capped at 1 GiB.
- **Tunnel control messages are IPv4 only.**
- **The follower's "hello" message is unauthenticated.** It can only ask the leader to change keys early, at most once every ten seconds.

## Future work

- Independent security audit.
- A core rewritten in a memory-safe compiled language.
- Sticks or a small appliance with a secure element, so keys never reach the host and wiping is real.
- One-time-pad mode for small, high-value data.
- Streaming for large files, IPv6, and a management view for many pairs.
