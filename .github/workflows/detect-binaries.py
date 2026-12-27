#!/usr/bin/env python3
"""Format-independent executable inventory for app bundles and extracted trees.

Detection is intentionally separate from decompilation: a recognized file is
not evidence that its architecture, protection, or semantics were analyzed.
LIEF supplies metadata when it can parse the image; magic-based identification
still records a candidate when metadata parsing fails.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import os
import sys
from pathlib import Path

MACHO_MAGICS = {
    bytes.fromhex(value) for value in (
        "feedface", "cefaedfe", "feedfacf", "cffaedfe",
        "cafebabe", "bebafeca", "cafebabf", "bfbafeca",
    )
}


def detect_format(prefix: bytes) -> str | None:
    if prefix[:4] in MACHO_MAGICS:
        return "Mach-O"
    if prefix.startswith(b"\x7fELF"):
        return "ELF"
    if prefix.startswith(b"MZ") and len(prefix) >= 64:
        pe_offset = int.from_bytes(prefix[0x3C:0x40], "little")
        if 0 <= pe_offset <= len(prefix) - 4 and prefix[pe_offset:pe_offset + 4] == b"PE\\0\\0":
            return "PE"
    return None


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def lief_metadata(path: Path) -> list[tuple[str, str]]:
    try:
        import lief
        parsed = lief.parse(str(path))
    except Exception:
        return []
    if parsed is None:
        return []
    images = list(parsed) if not hasattr(parsed, "header") else [parsed]
    rows = []
    for image in images:
        header = getattr(image, "header", None)
        if header is None:
            continue
        rows.append((
            str(getattr(header, "machine_type", getattr(header, "cpu_type", "unknown"))),
            str(getattr(header, "file_type", "unknown")),
        ))
    return rows or [("unknown", "unknown")]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("root", type=Path, help="directory tree to inventory")
    parser.add_argument("output", type=Path, help="TSV output path")
    args = parser.parse_args()
    if not args.root.is_dir():
        parser.error(f"root is not a directory: {args.root}")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    fields = ("path", "format", "architecture", "file_type", "size", "sha256", "metadata_status")
    count = 0
    with args.output.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields, delimiter="\t")
        writer.writeheader()
        for path in sorted(args.root.rglob("*")):
            if not path.is_file() or path.is_symlink():
                continue
            try:
                with path.open("rb") as binary:
                    prefix = binary.read(4096)
                image_format = detect_format(prefix)
                if image_format is None:
                    continue
                metadata = lief_metadata(path)
                if not metadata:
                    metadata = [("unknown", "unknown")]
                for architecture, file_type in metadata:
                    writer.writerow({
                        "path": path.relative_to(args.root).as_posix(),
                        "format": image_format,
                        "architecture": architecture,
                        "file_type": file_type,
                        "size": path.stat().st_size,
                        "sha256": sha256(path),
                        "metadata_status": "parsed" if architecture != "unknown" else "format_detected_metadata_unavailable",
                    })
                    count += 1
            except OSError as exc:
                print(f"WARNING: cannot inventory {path}: {exc}", file=sys.stderr)
    print(f"Binary inventory: {count} image records written to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
