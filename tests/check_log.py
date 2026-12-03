"""Test helper: check that a transfer log is well formed and holds no secrets.

usage: check_log.py LOGFILE PASSPHRASEFILE [MIN_NEW_SENDS]
"""
import json
import sys

ALLOWED = {"t", "event", "key", "file", "out", "bytes", "digest", "receipt_sha256",
           "resend_of", "action", "reason", "mac"}
words = open(sys.argv[2]).read().split()
sends = 0
for line in open(sys.argv[1]):
    entry = json.loads(line)  # raises if a line is damaged or interleaved
    extra = set(entry) - ALLOWED
    assert not extra, f"unexpected fields: {extra}"
    assert not any(w in line for w in words), "passphrase word found in the log"
    if entry["event"] in ("send", "receive", "confirm"):
        assert len(entry.get("mac", "")) == 64, "line is not authenticated"
    sends += entry["event"] == "send"
if len(sys.argv) > 3:
    assert sends >= int(sys.argv[3]), f"only {sends} sends logged"
