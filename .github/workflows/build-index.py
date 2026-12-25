#!/usr/bin/env python3
"""Build searchable indexes from Ghidra C and assembly output."""
import ast
import csv
import re
import sys
from collections import defaultdict
from pathlib import Path

root = Path(sys.argv[1])
out = root / "12-search-index"
out.mkdir(parents=True, exist_ok=True)
sources = sorted(root.rglob("function_*.*"))
functions = {}
rows = []
for path in sources:
    if path.suffix not in {".c", ".asm"}:
        continue
    try:
        first = path.open(encoding="utf-8", errors="replace").readline().strip()
    except OSError:
        continue
    # Ghidra output headers are "// name @address" for C and "; name @address" for ASM.
    match = re.match(r"^[;/]\s*(.*?)\s+@(0x[0-9a-fA-F]+|[0-9a-fA-F]+)\s*$", first)
    if not match:
        continue
    name, address = match.groups()
    address = address.lower()
    kind = "C" if path.suffix == ".c" else "assembly"
    rel = path.relative_to(root).as_posix()
    functions[address] = (name, rel)
    rows.append((address, name, kind, rel))

with (out / "functions.tsv").open("w", newline="", encoding="utf-8") as f:
    w = csv.writer(f, delimiter="\t")
    w.writerow(["address", "name", "format", "file"])
    w.writerows(sorted(rows))

# Extract unique printable C string literals, retaining every source location.
string_rows = set()
for path in root.rglob("function_*.c"):
    rel = path.relative_to(root).as_posix()
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        continue
    for line_no, line in enumerate(text.splitlines(), 1):
        # Match ordinary quoted literals; skip character literals and malformed escapes.
        for token in re.findall(r'"(?:\\.|[^"\\])*"', line):
            try:
                value = ast.literal_eval(token)
            except (SyntaxError, ValueError):
                continue
            if isinstance(value, str) and len(value) >= 4 and any(ch.isprintable() for ch in value):
                string_rows.add((value.replace("\t", " ").replace("\n", "\\n"), rel, line_no))

with (out / "strings.tsv").open("w", newline="", encoding="utf-8") as f:
    w = csv.writer(f, delimiter="\t")
    w.writerow(["string", "file", "line"])
    w.writerows(sorted(string_rows, key=lambda x: (x[0].casefold(), x[1], x[2])))

# Heuristic cross-reference index: list known function entry addresses mentioned
# in another function's decompiled source. These are hints, not proven call edges.
address_lookup = {a: (n, p) for a, (n, p) in functions.items()}
xref_rows = set()
for path in root.rglob("function_*.c"):
    source = path.relative_to(root).as_posix()
    try:
        text = path.read_text(encoding="utf-8", errors="replace").lower()
    except OSError:
        continue
    # Scan each source once, then resolve tokens through the address map.
    # This avoids comparing every source file against every known function.
    for token in re.findall(r"(?<![0-9a-f])(?:0x)?[0-9a-f]{6,16}(?![0-9a-f])", text):
        address = token.removeprefix("0x")
        target = address_lookup.get(address) or address_lookup.get("0x" + address)
        if target is None:
            continue
        target_name, target_file = target
        if source != target_file:
            xref_rows.add((source, address, target_name, target_file))

with (out / "references.tsv").open("w", newline="", encoding="utf-8") as f:
    w = csv.writer(f, delimiter="\t")
    w.writerow(["source_file", "referenced_address", "target_name", "target_file", "note"])
    for row in sorted(xref_rows):
        w.writerow([*row, "address mention; verify before treating as a call"])

(out / "README.txt").write_text(
    "SEARCH INDEX\n\n"
    "functions.tsv: address, Ghidra function name, output format, and file.\n"
    "strings.tsv: printable string literals found in decompiled C, with file and line.\n"
    "references.tsv: heuristic address mentions that may indicate relationships.\n\n"
    "References are candidate cross-references, not guaranteed call edges. "
    "String extraction is limited to strings present in decompiled C output.\n",
    encoding="utf-8",
)
print(f"Indexed {len(rows)} functions, {len(string_rows)} string occurrences, and {len(xref_rows)} candidate references.")
