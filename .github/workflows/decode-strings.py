#!/usr/bin/env python3
"""Extract readable, provenance-tracked candidates from common text encodings.

These are static decoding candidates only; this script does not execute the app
or claim that a candidate was used at runtime.
"""
import base64
import binascii
import csv
import math
import re
import sys
from collections import Counter
from pathlib import Path
from urllib.parse import unquote

source, destination = map(Path, sys.argv[1:3])
candidates = set()


def looks_like_text(value):
    """Reject binary-looking and high-noise decodes without requiring English."""
    if len(value) < 5 or not value.isascii():
        return False
    if any(not ch.isprintable() for ch in value):
        return False
    letters = sum(ch.isalpha() for ch in value)
    if letters < 4 or letters / len(value) < 0.55:
        return False
    if not any(len(run) >= 4 for run in re.findall(r"[A-Za-z]+", value)):
        return False
    if not (value[0].isalnum() or value[0] in "/?#"):
        return False
    # Long random-looking outputs are usually binary that happened to decode as
    # UTF-8. Keep common words, identifiers, URLs, and paths; drop high entropy.
    if len(value) >= 20:
        counts = Counter(value)
        entropy = -sum((n / len(value)) * math.log2(n / len(value))
                       for n in counts.values())
        if entropy > 4.4:
            return False
    return True


def add(raw, method, line_number, encoded):
    try:
        value = raw.decode("utf-8").strip()
    except UnicodeDecodeError:
        return
    if not looks_like_text(value):
        return
    candidates.add((method, line_number, encoded, value))


for line_number, line in enumerate(
        source.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
    encoded = line.strip()
    if not encoded:
        continue
    if re.fullmatch(r"[A-Za-z0-9+/]{8,}={0,2}", encoded):
        try:
            add(base64.b64decode(encoded + "=" * (-len(encoded) % 4), validate=True),
                "base64", line_number, encoded)
        except (binascii.Error, ValueError):
            pass
    if re.fullmatch(r"(?:[0-9a-fA-F]{2}){4,}", encoded):
        try:
            add(bytes.fromhex(encoded), "hex", line_number, encoded)
        except ValueError:
            pass
    if re.search(r"%[0-9a-fA-F]{2}", encoded):
        decoded = unquote(encoded)
        if decoded != encoded:
            add(decoded.encode("utf-8"), "url-percent", line_number, encoded)

with destination.open("w", newline="", encoding="utf-8") as stream:
    writer = csv.writer(stream, delimiter="\t")
    writer.writerow(["method", "source_line", "encoded_source",
                     "decoded_candidate", "verification"])
    for method, line_number, encoded, value in sorted(
            candidates, key=lambda item: (item[0], item[1], item[3].casefold())):
        writer.writerow([method, line_number, encoded, value,
                         "candidate_only_not_runtime_verified"])
print(f"Decoded {len(candidates)} readable candidates from common encodings.")
