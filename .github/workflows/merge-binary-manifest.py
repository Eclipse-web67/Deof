#!/usr/bin/env python3
"""Combine isolated per-binary manifest rows into the final TSV and summary."""
import csv
import glob
import os
import sys


def main(root):
    rows = []
    paths = sorted(glob.glob(os.path.join(root, "*", "manifest-row.tsv")))
    for path in paths:
        with open(path, newline="", encoding="utf-8") as stream:
            row_list = list(csv.reader(stream, delimiter="\t"))
        if len(row_list) != 1 or len(row_list[0]) != 6:
            raise SystemExit(f"Invalid embedded-binary manifest row in {path}")
        rows.append(row_list[0])

    seen = set()
    counts = {}
    for row in rows:
        if row[0] in seen:
            raise SystemExit(f"Duplicate embedded Mach-O path in manifest: {row[0]}")
        seen.add(row[0])
        counts[row[1]] = counts.get(row[1], 0) + 1

    manifest = os.path.join(root, "binary-manifest.tsv")
    with open(manifest, "w", newline="", encoding="utf-8") as stream:
        writer = csv.writer(stream, delimiter="\t", lineterminator="\n")
        writer.writerow(["path", "status", "architecture", "c_functions",
                         "asm_fallback", "output"])
        writer.writerows(rows)

    summary = os.path.join(root, "summary.txt")
    with open(summary, "w", encoding="utf-8") as stream:
        stream.write("Independent bundled-binary decompilation\n")
        for status, count in sorted(counts.items()):
            stream.write(f"{status}: {count}\n")
        stream.write(f"Total: {len(rows)}\n")
    print(f"Merged {len(rows)} embedded-binary manifest rows.")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Usage: merge-binary-manifest.py <binary-output-directory>")
    main(sys.argv[1])
