#!/usr/bin/env python3
"""Extract provenance-tracked static string candidates from common encodings.

No candidate is treated as runtime-confirmed or as proof of recovered behavior.
"""
import base64
import binascii
import codecs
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
    if len(value) >= 20:
        counts = Counter(value)
        entropy = -sum((n / len(value)) * math.log2(n / len(value))
                       for n in counts.values())
        if entropy > 4.4:
            return False
    return True


def add(value, method, line_number, encoded):
    value = value.strip()
    if looks_like_text(value):
        candidates.add((method, line_number, encoded, value))


def add_bytes(raw, method, line_number, encoded):
    try:
        add(raw.decode("utf-8"), method, line_number, encoded)
    except UnicodeDecodeError:
        return


def decode_line(encoded, line_number):
    # Standard and URL-safe Base64, including omitted padding.
    if not any(ch.isspace() for ch in encoded) and re.fullmatch(r"[A-Za-z0-9_+/=-]{8,}", encoded):
        padded = encoded + "=" * (-len(encoded) % 4)
        decoders = [("base64-url-safe", base64.urlsafe_b64decode)] if ("_" in encoded or "-" in encoded) else [("base64", base64.b64decode)]
        for method, decoder in decoders:
            try:
                raw = decoder(padded)
                add_bytes(raw, method, line_number, encoded)
            except (binascii.Error, ValueError):
                pass

    if re.fullmatch(r"(?:[0-9a-fA-F]{2}){4,}", encoded):
        try:
            add_bytes(bytes.fromhex(encoded), "hex", line_number, encoded)
        except ValueError:
            pass

    if re.search(r"%[0-9a-fA-F]{2}", encoded):
        decoded = unquote(encoded)
        if decoded != encoded:
            add(decoded, "url-percent", line_number, encoded)

    # Common lightweight source/data transformations.
    if len(encoded) >= 8 and encoded.isprintable() and any(ch.isspace() for ch in encoded):
        add(codecs.decode(encoded, "rot_13"), "rot13", line_number, encoded)
        add(encoded[::-1], "reversed", line_number, encoded)

    if "\\u" in encoded or "\\x" in encoded:
        try:
            decoded = codecs.decode(encoded, "unicode_escape")
            add(decoded, "unicode-escape", line_number, encoded)
        except (UnicodeDecodeError, UnicodeEncodeError, ValueError):
            pass


for line_number, line in enumerate(
        source.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
    encoded = line.strip()
    if encoded:
        decode_line(encoded, line_number)

with destination.open("w", newline="", encoding="utf-8") as stream:
    writer = csv.writer(stream, delimiter="\t")
    writer.writerow(["method", "source_line", "encoded_source",
                     "decoded_candidate", "verification"])
    for method, line_number, encoded, value in sorted(
            candidates, key=lambda item: (item[0], item[1], item[3].casefold())):
        writer.writerow([method, line_number, encoded, value,
                         "candidate_only_not_runtime_verified"])
print(f"Decoded {len(candidates)} readable candidates from common encodings.")
