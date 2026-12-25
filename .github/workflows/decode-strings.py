#!/usr/bin/env python3
"""Extract clearly labelled candidates from common text encodings in binary strings."""
import base64
import binascii
import csv
import re
import sys
from pathlib import Path
from urllib.parse import unquote

source, destination = map(Path, sys.argv[1:3])
candidates = set()

def add(raw, method):
    try:
        value = raw.decode("utf-8")
    except UnicodeDecodeError:
        return
    value = value.strip()
    if len(value) < 4 or not any(ch.isalnum() for ch in value):
        return
    if sum(ch.isprintable() for ch in value) / len(value) < 0.95:
        return
    if len(set(value)) == 1:
        return
    candidates.add((method, value))

for line in source.read_text(encoding="utf-8", errors="replace").splitlines():
    value = line.strip()
    if not value:
        continue
    if re.fullmatch(r"[A-Za-z0-9+/]{8,}={0,2}", value):
        try:
            add(base64.b64decode(value + "=" * (-len(value) % 4), validate=True), "base64")
        except (binascii.Error, ValueError):
            pass
    if re.fullmatch(r"(?:[0-9a-fA-F]{2}){4,}", value):
        try:
            add(bytes.fromhex(value), "hex")
        except ValueError:
            pass
    if re.search(r"%[0-9a-fA-F]{2}", value):
        decoded = unquote(value)
        if decoded != value:
            add(decoded.encode("utf-8"), "url-percent")

with destination.open("w", newline="", encoding="utf-8") as stream:
    writer = csv.writer(stream, delimiter="\t")
    writer.writerow(["method", "decoded_candidate", "verification"])
    for method, value in sorted(candidates, key=lambda item: (item[0], item[1].casefold())):
        writer.writerow([method, value, "candidate_only_not_runtime_verified"])
print(f"Decoded {len(candidates)} printable candidates from common encodings.")
