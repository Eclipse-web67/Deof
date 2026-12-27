#!/usr/bin/env python3
"""Inventory every Mach-O in an app bundle and recover high-confidence static string candidates.

This is conservative static analysis: candidates are not claimed to be runtime-decrypted.
"""
import argparse
import base64
import codecs
import csv
import hashlib
import json
import os
import re
import struct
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

URL_CANDIDATE = re.compile(
    r"https?://(?:localhost|(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})(?::[0-9]{1,5})?(?:/[^\s\"']*)?",
    re.IGNORECASE,
)
SIGNAL_CANDIDATE = re.compile(
    r"(?<![A-Za-z0-9_])(?:token|secret|decrypt|password|credential|authorization|oauth|"
    r"api[_ -]?key|private[_ -]?key|config|roblox|bearer|cipher|encryption)(?![A-Za-z0-9_])",
    re.IGNORECASE,
)

JSON_KEY_CANDIDATE = re.compile(
    r"(?<![A-Za-z0-9_])(?:url|endpoint|host|headers|request|response|version|bundleidentifier|"
    r"appname|token|secret|auth|config|key|encryption|cipher|decrypt)(?![A-Za-z0-9_])",
    re.IGNORECASE,
)

def json_has_signal(value):
    if isinstance(value, dict):
        for key, child in value.items():
            if JSON_KEY_CANDIDATE.search(str(key)) or json_has_signal(child):
                return True
    elif isinstance(value, list):
        return any(json_has_signal(child) for child in value)
    elif isinstance(value, str):
        return bool(URL_CANDIDATE.search(value) or SIGNAL_CANDIDATE.search(value))
    return False

def useful(value):
    """Keep decoded candidates with concrete URL, security, or JSON signals."""
    if URL_CANDIDATE.search(value) or SIGNAL_CANDIDATE.search(value):
        return True
    try:
        parsed = json.loads(value)
    except (TypeError, ValueError):
        return False
    return isinstance(parsed, (dict, list)) and json_has_signal(parsed)


def readable_text_candidate(value):
    """Recognize plausible decoded prose/identifiers without requiring security keywords.

    This deliberately has a higher lexical bar than ordinary printable ASCII:
    it avoids promoting random Base64/XOR noise while allowing application text
    such as feature names, messages, configuration labels, and endpoint paths.
    """
    value = value.strip()
    if len(value) < 8 or not value.isascii() or not value.isprintable():
        return False
    letters = [char for char in value if char.isalpha()]
    if len(letters) < 6 or len(letters) / len(value) < 0.60:
        return False
    words = re.findall(r"[A-Za-z]{2,}", value)
    if len(words) < 2 or max(map(len, words), default=0) < 3:
        return False
    vowel_ratio = sum(char.lower() in "aeiou" for char in letters) / len(letters)
    return 0.18 <= vowel_ratio <= 0.58

def xor_source_is_plain(source, decoded):
    """Reject XOR output when the original bytes are already meaningful text."""
    normalized = source.replace(b"\x00", b" ")
    if normalized.strip().lower() == decoded.strip().lower():
        return True
    source_text = normalized.decode("ascii", "ignore").strip()
    return bool(source_text and useful(source_text))

def cpu_type_id(value):
    """Normalize LIEF CPU type values to the numeric Mach-O CPU_TYPE constant."""
    try:
        return int(value)
    except (TypeError, ValueError):
        pass
    text = str(value).upper()
    names = {
        "ARM64": 0x0100000C, "AARCH64": 0x0100000C,
        "ARM": 12, "X86_64": 0x01000007, "AMD64": 0x01000007,
        "X86": 7, "I386": 7, "POWERPC64": 0x01000012, "POWERPC": 18,
    }
    for name, number in names.items():
        if name in text:
            return number
    return None

def count_uleb128_function_starts(data):
    """Count nonzero ULEB128 deltas in an LC_FUNCTION_STARTS payload."""
    count = 0
    pos = 0
    while pos < len(data):
        value = 0
        shift = 0
        while pos < len(data):
            byte = data[pos]
            pos += 1
            value |= (byte & 0x7F) << shift
            if byte < 0x80:
                break
            shift += 7
            if shift > 63:
                return None
        else:
            return None
        if value == 0:
            return count
        count += 1
    return None

def _macho_slice_function_starts(stream, base, slice_size):
    stream.seek(base)
    header = stream.read(32)
    if len(header) < 28:
        return None
    formats = {
        b"\xcf\xfa\xed\xfe": ("<", True),
        b"\xfe\xed\xfa\xcf": (">", True),
        b"\xce\xfa\xed\xfe": ("<", False),
        b"\xfe\xed\xfa\xce": (">", False),
    }
    if header[:4] not in formats:
        return None
    endian, is_64 = formats[header[:4]]
    header_size = 32 if is_64 else 28
    fmt = endian + ("IiiIIIII" if is_64 else "IiiIIII")
    values = struct.unpack_from(fmt, header, 0)
    ncmds, sizeofcmds = values[4], values[5]
    if header_size + sizeofcmds > slice_size:
        return None
    commands = stream.read(sizeofcmds)
    pos = 0
    for _ in range(ncmds):
        if pos + 8 > len(commands):
            return None
        cmd, cmdsize = struct.unpack_from(endian + "II", commands, pos)
        if cmdsize < 8 or pos + cmdsize > len(commands):
            return None
        if cmd == 0x26 and cmdsize >= 16:  # LC_FUNCTION_STARTS
            dataoff, datasize = struct.unpack_from(endian + "II", commands, pos + 8)
            if dataoff + datasize > slice_size:
                return None
            stream.seek(base + dataoff)
            payload = stream.read(datasize)
            if len(payload) != datasize:
                return None
            return count_uleb128_function_starts(payload)
        pos += cmdsize
    return 0

def macho_function_start_counts(path):
    """Read LC_FUNCTION_STARTS counts for thin or universal Mach-O files."""
    counts = {}
    try:
        with path.open("rb") as stream:
            prefix = stream.read(8)
            if len(prefix) < 4:
                return counts
            magic_be = int.from_bytes(prefix[:4], "big")
            fat_magics = (0xCAFEBABE, 0xCAFEBABF, 0xBEBAFECA, 0xBFBAFECA)
            if magic_be in fat_magics:
                endian = ">" if magic_be in (0xCAFEBABE, 0xCAFEBABF) else "<"
                is_64 = magic_be in (0xCAFEBABF, 0xBFBAFECA)
                if len(prefix) < 8:
                    return counts
                nfat = struct.unpack_from(endian + "I", prefix, 4)[0]
                arch_size = 32 if is_64 else 20
                for index in range(nfat):
                    stream.seek(8 + index * arch_size)
                    entry = stream.read(arch_size)
                    if len(entry) != arch_size:
                        break
                    if is_64:
                        cputype, _subtype, offset, size = struct.unpack_from(endian + "iiQQ", entry)
                    else:
                        cputype, _subtype, offset, size = struct.unpack_from(endian + "iiII", entry)
                    result = _macho_slice_function_starts(stream, offset, size)
                    if result is not None:
                        counts[cputype] = result
            else:
                stream.seek(0)
                result = _macho_slice_function_starts(stream, 0, path.stat().st_size)
                if result is not None:
                    stream.seek(0)
                    header = stream.read(12)
                    for endian in ("<", ">"):
                        magic = struct.unpack_from(endian + "I", header, 0)[0]
                        if magic in (0xFEEDFACE, 0xFEEDFACF):
                            counts[struct.unpack_from(endian + "i", header, 4)[0]] = result
                            break
    except (OSError, OverflowError, struct.error, ValueError):
        return {}
    return counts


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
            if value and (useful(value) or readable_text_candidate(value)):
                confidence = "candidate" if useful(value) else "low-confidence"
                found.append((match.start(), method, "", value, confidence))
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
            if value and (useful(value) or readable_text_candidate(value)):
                confidence = "heuristic" if useful(value) else "low-confidence"
                found.append((match.start(), method, "", value, confidence))
    return found

def decoded_section_candidates_chunked(data, chunk_size=1024 * 1024, overlap=64 * 1024):
    """Scan large sections in overlapping windows without dropping their tail.

    Offsets in the returned records remain relative to the original section.
    Overlap catches encoded runs that cross a window boundary; duplicate hits
    are removed by their complete candidate identity.
    """
    if chunk_size <= overlap or overlap <= 0:
        raise ValueError("chunk_size must be greater than a positive overlap")
    if len(data) <= chunk_size:
        return decoded_section_candidates(data)
    found, seen = [], set()
    step = chunk_size - overlap
    for start in range(0, len(data), step):
        chunk = data[start:start + chunk_size]
        for offset, method, key, value, confidence in decoded_section_candidates(chunk):
            row = (start + offset, method, key, value, confidence)
            if row not in seen:
                seen.add(row)
                found.append(row)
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
                        "uuid", "segment_count", "section_count", "function_start_count", "linked_libraries",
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
                function_start_counts = macho_function_start_counts(path)
                for binary in binaries(parsed):
                    header = getattr(binary, "header", None)
                    sections = list(getattr(binary, "sections", []))
                    segments = list(getattr(binary, "segments", []))
                    arch_value = getattr(header, "cpu_type", "unknown")
                    arch = str(arch_value)
                    cpu_id = cpu_type_id(arch_value)
                    function_start_count = function_start_counts.get(cpu_id)
                    if function_start_count is None and len(function_start_counts) == 1:
                        function_start_count = next(iter(function_start_counts.values()))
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
                        "function_start_count": "" if function_start_count is None else function_start_count,
                        "linked_libraries": ";".join(libraries), "rpaths": ";".join(rpaths),
                        "encrypted": encrypted,
                    })
                    for section in sections:
                        sec_name = str(getattr(section, "name", ""))
                        # Encoded strings are most likely in constant/data sections.
                        # Scan large sections in overlapping windows instead of silently
                        # excluding them; reserve the expensive XOR sweep for small sections.
                        if not any(token in sec_name.lower() for token in
                                   ("cstring", "const", "cfstring", "objc", "swift", "literal", "data")):
                            continue
                        try:
                            data = bytes(section.content)
                        except Exception:
                            continue
                        offset = int(getattr(section, "offset", 0))
                        va = int(getattr(section, "virtual_address", 0))
                        large_section = len(data) > 2 * 1024 * 1024
                        sources = (decoded_section_candidates_chunked(data) if large_section
                                   else decoded_section_candidates(data))
                        # Single-byte XOR is reported only when the decoded text has
                        # strong semantic indicators; arbitrary printable noise is omitted.
                        # Fast prefilter: test each XOR key on a small, evenly sampled
                        # slice. Only fully decode keys whose sample is overwhelmingly
                        # printable; this avoids 255 full-section passes in the common case.
                        sample = data[::16][:4096]
                        identity_table = bytes(range(256))
                        for key in range(1, 256) if not large_section else ():
                            translation = bytes(value ^ key for value in range(256))
                            table = bytes.maketrans(identity_table, translation)
                            sampled = sample.translate(table)
                            printable_ratio = sum(32 <= byte <= 126 for byte in sampled) / max(1, len(sampled))
                            if printable_ratio < 0.82:
                                continue
                            decoded = data.translate(table)
                            for match in PRINTABLE.finditer(decoded):
                                value = text_value(match.group())
                                source = data[match.start():match.end()]
                                if (value and useful(value)
                                        and not (key == 0x20 and xor_source_is_plain(source, match.group()))):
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
