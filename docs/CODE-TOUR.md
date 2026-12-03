# A tour of the code

The whole tool is one file, `twinusb.py`. This page walks through it so you can read it with a map in hand. It assumes you know some Python and nothing about cryptography.

The long comment at the top of the file is the exact reference for every file format and message. Each function has its own short description. This page explains how the pieces fit together.

## The idea in four sentences

Two sticks hold the same long list of random keys. Each key has a number. To protect something, one side uses the next unused key and tells the other side its **number**. Both sides then erase that key so it can never be used again.

Everything else in the file exists to make those four sentences safe when things go wrong: two programs running at once, a power cut, a lost message, a stick that someone has tampered with.

## Words you will meet

| Word | Meaning |
|---|---|
| pair | Two sticks holding the same keys, identified by a random pair ID |
| reservoir | The key file on a stick, `reservoir.bin` |
| stick key | One 32-byte key from the reservoir |
| master key | A key derived from the passphrase. It unlocks the stick. |
| mask | Random-looking bytes derived from the master key and XORed over the stored keys, so a copied stick is unreadable |
| HMAC | A keyed fingerprint. Only someone with the key can produce or check it. Used to prove a header, a log line or a message has not been changed. |
| nonce | A random value that makes each encryption unique |

## The file in order

### Small helpers

`die` and `warn` print messages. `generate_passphrase` makes pronounceable random passphrases. `xor` combines two byte strings.

### Passphrase, header and locking

- `derive_master` turns the passphrase into the master key using scrypt, which is slow on purpose.
- `read_header` parses the first 4096 bytes of a reservoir: which pair it is, how many keys, which stick (A or B), which mode.
- `unlock` asks for the passphrase, checks it, and then checks the header's HMAC. This is where a tampered stick is caught. It also refuses a stick that claims to have no passphrase, unless you said to expect that.
- `Locked` is a file lock. Any code that picks, reads or wipes a key runs inside `with Locked(f):` so two commands cannot use the same key.
- `write_atomic` writes a file by creating a new one and renaming it into place. A half-written file never appears, and a link planted at that path is replaced and not followed.

### Reading and wiping keys

- `take_key` reads key number N and removes the mask. It returns `None` if the key has been wiped.
- `wipe_key` overwrites a key with zeros.

A wiped key is how the tool remembers that a key was used. That is why a replayed message fails: its key is gone.

### Transfer state

Each stick keeps a tiny state file with two numbers: how many keys it has sent with, and how many it has seen its twin use. `load_transfer_state` reads it, or rebuilds it by looking at which keys are wiped. `thresholds` works out when to warn and when to stop.

### Commands: build, passphrase, verify, info

`cmd_build` is the longest of these. It writes a header to each stick, then generates random keys in 4 MB chunks and writes each chunk to both sticks, so the two files match exactly apart from the A/B flag.

### Transfer log and receipts

- `log_event` appends one line of JSON to the log, with an HMAC.
- `read_log` reads the log back and discards lines whose HMAC is wrong.
- `receipt_value` computes the value a receiver returns to prove delivery.

### Transfer mode

This is the heart of the file. Read `do_send` and `cmd_receive` side by side.

**Sending (`do_send`):**

1. Read the file to send.
2. Unlock the stick.
3. Take the lock. Work out the next key number: stick A counts up from 0, stick B counts down from the last key.
4. Save the new position **before** reading the key. If the machine dies now, a key is wasted, which is harmless.
5. Read the key, then wipe it from the stick. Release the lock.
6. Encrypt the file with AES-256-GCM and write the result. The output starts with the pair ID, the key number and a random nonce.
7. Log the send.

**Receiving (`cmd_receive`):**

1. Read the key number from the file's header.
2. Unlock the stick and read that key. If it is already wiped, this is a duplicate or a replay: refuse.
3. Decrypt. If the file was altered in any way, decryption fails: refuse, and leave the key alone.
4. Write the decrypted file to disk.
5. Take the lock, wipe the key, update the state.
6. Write a receipt and log the transfer.

Notice the two sides wipe at different moments. The sender wipes before sending, so it can never reuse a key. The receiver wipes after verifying, so a forgery cannot destroy the key a real transfer needs.

`cmd_resend`, `cmd_confirm` and `cmd_log` are built on the log.

### Tunnel mode

WireGuard can mix an extra secret, the preshared key, into its handshake. Tunnel mode keeps that secret changing.

- `tunnel_lead` runs on stick A. On a timer it takes the next key and sends the follower a short message: "use key N, and here is proof I hold it." It repeats the message until it hears back.
- `tunnel_follow` runs on stick B. It checks the proof against its own copy of key N. If the proof is good it loads the key into WireGuard and replies.
- `tun_pack` and `tun_unpack` build and parse those messages. `set_psk` hands the key to WireGuard.

The proof is an HMAC made with a key derived from stick key N. An attacker who does not hold the stick cannot produce it, and seeing it tells them nothing about the tunnel key, which is derived separately.

### Command line

`main` declares every command and option with `argparse` and calls the matching `cmd_` function.

## Where the safety checks live

| If you want to see how the tool... | Read |
|---|---|
| stops two commands using one key | `Locked`, and its use in `do_send` |
| survives a crash mid-send | the order of `save_state`, `take_key`, `wipe_key` in `do_send` |
| detects a tampered stick | `unlock` and `header_mac` |
| rejects a replay | the `take_key(...) is None` checks in `cmd_receive` |
| rejects an altered file | the `InvalidTag` handler in `cmd_receive` |
| keeps the two sticks from colliding | `thresholds` and the `left <= 0` check in `do_send` |
| refuses a forged log line | `read_log` and `entry_mac` |
| ignores a forged tunnel message | `tun_ok`, called in `tunnel_follow` |

## Trying it without any sticks

Any two folders can stand in for sticks:

```bash
mkdir a b
./twinusb.py build a b --size-mb 1 --generate-passphrase
```

`tests/test_transfer.sh` does exactly this and is a good second thing to read after `do_send`.
