#!/usr/bin/env python3
"""Inventory every Mach-O in an app bundle and recover high-confidence static string candidates.

This is conservative static analysis: candidates are not claimed to be runtime-decrypted.
"""
import argparse
import base64
import codecs
import csv
import hashlib
import os
import re
import sys
from urllib.parse import unquote_to_bytes
from pathlib import Path

MACHO_MAGICS = {
    bytes.fromhex(x) for x in (
        "feedface", "cefaedfe", "feedfacf", "cffaedfe",
        "cafebabe", "bebafeca", "cafebabf", "bfbafeca",
    )
}
PRINTABLE = re.compile(rb"[ -~]{8,}")
B64 = re.compile(rb"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/])")
HEX = re.compile(rb"(?<![0-9A-Fa-f])[0-9A-Fa-f]{16,}(?![0-9A-Fa-f])")
URL_B64 = re.compile(rb"(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{16,}={0,2}(?![A-Za-z0-9_-])")
PERCENT = re.compile(rb"(?:%[0-9A-Fa-f]{2}){6,}")
ESCAPED = re.compile(rb"(?:\\x[0-9A-Fa-f]{2}){6,}|(?:\\u[0-9A-Fa-f]{4}){6,}")
SIGNALS = ("http", "https", "://", "json", "token", "key", "secret", "decrypt",
           "config", "api", "roblox", "script", "function", "user", "auth")

def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()

def text_value(raw):
    try:
        value = raw.decode("utf-8")
    except UnicodeDecodeError:
        return ""
    value = value.strip()
    if len(value) < 6 or not value.isprintable():
        return ""
    return value

def tsv_value(value):
    """Keep one inventory record on one physical TSV line."""
    return re.sub(r"[\t\r\n]+", " ", str(value)).strip()

def library_name(value):
    # LIEF library-command objects stringify to multi-line load-command dumps.
    # Prefer their actual install name, falling back to a sanitized string.
    return tsv_value(getattr(value, "name", value))

def useful(value):
    low = value.lower()
    return any(word in low for word in SIGNALS) or "://" in low or (
        value.startswith("{") and "}" in value
    )

def decoded_section_candidates(data):
    """Return static decoded-string leads with section-relative offsets.

    These are deliberately labelled candidates: static transforms do not prove
    that the application executes the same decoding at runtime.
    """
    found = []
    patterns = (
        (B64, "base64", lambda token: base64.b64decode(token, validate=True)),
        (URL_B64, "base64-url-safe",
         lambda token: base64.b64decode(token, altchars=b"-_", validate=True)),
        (HEX, "hex", lambda token: bytes.fromhex(token.decode("ascii"))),
        (PERCENT, "url-percent", unquote_to_bytes),
        (ESCAPED, "escaped-unicode",
         lambda token: token.decode("ascii").encode("utf-8").decode("unicode_escape").encode("utf-8")),
    )
    for pattern, method, decoder in patterns:
        for match in pattern.finditer(data):
            try:
                value = text_value(decoder(match.group()))
            except (ValueError, UnicodeError, base64.binascii.Error):
                continue
            if value and useful(value):
                found.append((match.start(), method, "", value, "candidate"))
    for match in PRINTABLE.finditer(data):
        raw = match.group()
        try:
            original = raw.decode("ascii")
        except UnicodeDecodeError:
            continue
        for method, decoded in (
            ("rot13", codecs.decode(original, "rot_13")),
            ("reversed", original[::-1]),
        ):
            value = text_value(decoded.encode("utf-8"))
            if value and useful(value):
                found.append((match.start(), method, "", value, "heuristic"))
    return found

def binaries(parsed):
    if parsed is None:
        return []
    if hasattr(parsed, "sections"):
        return [parsed]
    try:
        return [item for item in parsed if hasattr(item, "sections")]
    except TypeError:
        return []

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("bundle", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    try:
        import lief
    except Exception as exc:
        raise SystemExit(f"LIEF is required for Mach-O inventory: {exc}")

    inventory_path = args.output / "mach-o-inventory.tsv"
    candidate_path = args.output / "deob-string-candidates.tsv"
    inventory_fields = ["path", "sha256", "size", "architecture", "file_type",
                        "uuid", "segment_count", "section_count", "linked_libraries",
                        "rpaths", "encrypted"]
    candidate_fields = ["binary", "architecture", "section", "file_offset",
                        "virtual_address", "method", "key", "decoded_candidate",
                        "confidence", "verification"]
    seen = set()
    with inventory_path.open("w", newline="", encoding="utf-8") as inv_stream, candidate_path.open(
        "w", newline="", encoding="utf-8"
    ) as cand_stream:
        inv = csv.DictWriter(inv_stream, fieldnames=inventory_fields, delimiter="\t")
        cand = csv.DictWriter(cand_stream, fieldnames=candidate_fields, delimiter="\t")
        inv.writeheader()
        cand.writeheader()
        for path in sorted(args.bundle.rglob("*")):
            if not path.is_file() or path.is_symlink():
                continue
            try:
                with path.open("rb") as stream:
                    magic = stream.read(4)
                if magic not in MACHO_MAGICS:
                    continue
                parsed = lief.parse(str(path))
                for binary in binaries(parsed):
                    header = getattr(binary, "header", None)
                    sections = list(getattr(binary, "sections", []))
                    segments = list(getattr(binary, "segments", []))
                    arch = str(getattr(header, "cpu_type", "unknown"))
                    rel = str(path.relative_to(args.bundle))
                    uuid = str(getattr(binary, "uuid", "") or "")
                    libraries = sorted(library_name(x) for x in getattr(binary, "libraries", []))
                    rpaths = sorted(tsv_value(x) for x in getattr(binary, "rpaths", []))
                    encrypted = "unknown"
                    try:
                        encrypted = str(any(
                            "ENCRYPT" in str(getattr(command, "command", ""))
                            and int(getattr(command, "cryptid", 0)) != 0
                            for command in getattr(binary, "commands", [])
                        )).lower()
                    except Exception:
                        pass
                    inv.writerow({
                        "path": rel, "sha256": digest(path), "size": path.stat().st_size,
                        "architecture": arch, "file_type": str(getattr(header, "file_type", "unknown")),
                        "uuid": uuid, "segment_count": len(segments), "section_count": len(sections),
                        "linked_libraries": ";".join(libraries), "rpaths": ";".join(rpaths),
                        "encrypted": encrypted,
                    })
                    for section in sections:
                        sec_name = str(getattr(section, "name", ""))
                        # Encoded strings are most likely in constant/data sections.
                        # Skip executable code and very large sections to keep the scan bounded.
                        if not any(token in sec_name.lower() for token in
                                   ("cstring", "const", "cfstring", "objc", "swift", "literal", "data")):
                            continue
                        if int(getattr(section, "size", 0)) > 2 * 1024 * 1024:
                            continue
                        try:
                            data = bytes(section.content)
                        except Exception:
                            continue
                        offset = int(getattr(section, "offset", 0))
                        va = int(getattr(section, "virtual_address", 0))
                        sources = decoded_section_candidates(data)
                        # Single-byte XOR is reported only when the decoded text has
                        # strong semantic indicators; arbitrary printable noise is omitted.
                        # Fast prefilter: test each XOR key on a small, evenly sampled
                        # slice. Only fully decode keys whose sample is overwhelmingly
                        # printable; this avoids 255 full-section passes in the common case.
                        sample = data[::16][:4096]
                        identity_table = bytes(range(256))
                        for key in range(1, 256):
                            translation = bytes(value ^ key for value in range(256))
                            table = bytes.maketrans(identity_table, translation)
                            sampled = sample.translate(table)
                            printable_ratio = sum(32 <= byte <= 126 for byte in sampled) / max(1, len(sampled))
                            if printable_ratio < 0.82:
                                continue
                            decoded = data.translate(table)
                            for match in PRINTABLE.finditer(decoded):
                                value = text_value(match.group())
                                if value and useful(value):
                                    sources.append((match.start(), "xor-single-byte", f"0x{key:02x}", value, "heuristic"))
                        for rel_offset, method, key, value, confidence in sources:
                            identity = (rel, arch, sec_name, offset + rel_offset, method, key, value)
                            if identity in seen:
                                continue
                            seen.add(identity)
                            cand.writerow({
                                "binary": rel, "architecture": arch, "section": sec_name,
                                "file_offset": offset + rel_offset, "virtual_address": va + rel_offset,
                                "method": method, "key": key, "decoded_candidate": value,
                                "confidence": confidence,
                                "verification": "static_candidate_not_runtime_verified",
                            })
            except Exception as exc:
                print(f"WARNING: skipped {path}: {type(exc).__name__}: {exc}", file=sys.stderr)
    print(f"Mach-O inventory: {inventory_path}; decoded candidates: {candidate_path}")

if __name__ == "__main__":
    main()
