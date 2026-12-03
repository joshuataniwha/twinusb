# Contributing

Thank you for looking. The most useful thing anyone can do for this project right now is **try to break it**.

## Ways to help

- **Review the design.** [DESIGN.md](DESIGN.md) states the goals and the threat model. Holes in the reasoning matter more than bugs in the code.
- **Attack the code.** [SECURITY.md](SECURITY.md) lists ten flaws already found and fixed, with the method used. Find the eleventh.
- **Test what has not been tested:** physical USB sticks, FAT and exFAT filesystems, kernel WireGuard, two separate machines, macOS, a hardware random source.
- **Improve the explanations.** If something in the docs or the code comments was hard to follow, say where.

## Reporting a security problem

See [SECURITY.md](SECURITY.md). Please do not open a public issue for something that could put a user at risk.

## Before you send a change

1. Run the tests. All must pass.
   ```bash
   ./tests/test_transfer.sh
   ./tests/test_log_attacks.sh
   sudo ./tests/tunnel_live.sh      # if you touched tunnel mode or shared code
   ```
2. If you fixed a flaw, add a test that fails without your fix.
3. Keep it small. This is security code, and every extra line is something to review.
4. Update the docs in the same change: the comment at the top of `twinusb.py` for formats, `docs/USAGE.md` for options.

## House rules for the code

- One file, standard library only, apart from `cryptography` for AES-GCM.
- No new cryptographic primitives. Use AES-256-GCM, HMAC-SHA-256, SHA-256, SHAKE-256 and scrypt as they are used already.
- Fail closed. If in doubt, refuse and explain why in the error message.
- Never put a key or passphrase on a command line, in a log, or in an error message.
- Any code that picks, reads or wipes a key runs inside `with Locked(f):`.
- Every function gets a docstring that says what it is for.

## Licence

By contributing you agree that your contribution is released under the project's MIT licence.
