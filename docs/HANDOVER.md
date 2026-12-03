# Handover guide

A Twin USB pair is only as secure as the journey of its second stick. This guide sets out how to seal, send and receive that stick so any interference is noticed before the pair is used.

One rule runs through every step: **if anything about a handover looks wrong, destroy the pair and build a new one.** A rebuild costs two sticks.

## What you need

| Item | What to choose | Why |
|---|---|---|
| Two USB sticks | New, same model, from a retailer you trust | A used or altered stick could copy what is written to it |
| Tamper-evident bag | Serialized, one per stick | Shows if the stick was taken out |
| Lockable hard case | With padlock holes | Protects the stick and gives the seals something to lock |
| Numbered seals | Pull-tight or padlock-style, custom-printed with your organisation's name and unique serial numbers | A generic seal can be swapped for an identical one; a custom serial cannot |
| Courier | Tracked, signature required, named recipient. Or carry it by hand | Keeps a record of who held the case and when |
| Handover record | The template at the end of this guide | One page per pair, kept by both sites |

## Before the pair leaves

1. Build the pair on the offline machine with a passphrase. Write down the pair ID and fingerprint the tool prints.
2. Label the sticks A and B. Stick A stays with you.
3. Put stick B in a tamper-evident bag and note the bag's serial number.
4. Put the bag in the hard case, close it, and fit a numbered seal through each padlock hole. Note every seal number.
5. Photograph the sealed case so each seal number is readable.
6. Fill in the handover record.
7. Send the recipient the pair ID, fingerprint, bag serial, seal numbers and photos by a route other than the parcel, such as a phone call or a separate email. The fingerprint reveals nothing about the keys.

## In transit

The case, the seal record and the passphrase each travel by a different route, so intercepting one is not enough.

- **The case:** tracked courier with signature required and a named recipient, or carried by hand. Do not describe the contents as encryption keys on the outside.
- **The passphrase:** never inside the case. Read it aloud on a call or send it through a different service from the seal record, and only after the case has arrived intact.
- **Shipping abroad:** encryption items sent outside the United States fall under export rules. Check them before the case leaves the country.

## On arrival

Every check must pass before stick B is used for real data.

- [ ] The case came by the expected courier and was signed for by the named recipient
- [ ] Every seal number matches the numbers sent separately
- [ ] Seals and case show no cuts, glue, scratches around the latches or signs of re-closing
- [ ] The bag serial matches and the bag is intact
- [ ] `twinusb.py verify ... --expect <fingerprint>` reports MATCH
- [ ] A small test file sent in each direction decrypts correctly

## If anything is wrong

1. Stop. Do not plug stick B into a production machine, and do not send the passphrase if it has not gone yet.
2. Tell the sender by phone which check failed.
3. Destroy both sticks physically, A as well as B.
4. Record what happened on the handover record and keep it.
5. Build a new pair and send it by a different courier or by hand.

## Storage, replacement and destruction

- **Storage:** a stick lives in its server or in a locked container, nowhere else. Keep a short list of who may handle it.
- **Never copy, image or back up a stick.** A restored copy would hand out keys that were already used.
- **Passphrase:** store it apart from the stick, readable only by the account that runs the tool.
- **Capacity:** `twinusb.py info` shows how many keys remain, and the tool warns when fewer than 1,000,000 are left.
- **Replacement:** build a new pair every two to three years, sooner on a busy link, and at once if a stick goes missing or someone with access leaves.
- **Destruction:** shred or crush both sticks. Erasing flash memory does not reliably remove what was stored.

## What seals do and do not do

Seals reveal tampering. They do not prevent it.

| Safeguard | Protects against | Does not protect against |
|---|---|---|
| Numbered seals and photos | Someone opening the case unnoticed | A skilled attacker with time and matching seals |
| Custom-printed serials | Seals being swapped for identical generic ones | A supplier insider who can reprint your serials |
| Passphrase by a separate route | A copied stick being usable | Someone who intercepts both the stick and the passphrase |
| Fingerprint check and test transfer | A swapped, mismatched or damaged stick | A stick that was copied without being changed |

No step in this guide protects a computer that is already compromised. For the highest-value links, carry the stick by hand.

## Handover record

| Field | Entry |
|---|---|
| Pair ID | |
| Fingerprint | |
| Build date and built by | |
| Stick make and model | |
| Bag serial (stick B) | |
| Seal numbers | |
| Courier and tracking number | |
| Date sent | |
| Seal record sent by (route) | |
| Passphrase sent by (route) | |
| Received by and date | |
| Seals, bag and fingerprint verified | |
| Test transfer both ways | |
| Replacement due | |
| Destroyed on and by | |
