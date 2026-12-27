#!/usr/bin/env python3
"""Build clean string and direct-call indexes from Ghidra C/assembly output."""
import ast
import csv
import re
import sys
from collections import defaultdict
from pathlib import Path

root = Path(sys.argv[1])
out = root / "12-search-index"
out.mkdir(parents=True, exist_ok=True)
primary_root = root / "09-ghidra"
sources = sorted(primary_root.rglob("function_*.*"))
functions = {}
rows = []

HEADER = re.compile(r"^(?://|;)\s*(.*?)\s+@(0x[0-9a-fA-F]+|[0-9a-fA-F]+)\s*$")
for path in sources:
    if path.suffix not in {".c", ".asm"}:
        continue
    try:
        with path.open(encoding="utf-8", errors="replace") as stream:
            first = stream.readline().strip()
    except OSError:
        continue
    match = HEADER.match(first)
    if not match:
        continue
    name, address = match.groups()
    address = address.lower().removeprefix("0x")
    kind = "C" if path.suffix == ".c" else "assembly"
    rel = path.relative_to(root).as_posix()
    functions[address] = (name, rel, kind)
    rows.append((address, name, kind, rel))

with (out / "functions.tsv").open("w", newline="", encoding="utf-8") as stream:
    writer = csv.writer(stream, delimiter="\t")
    writer.writerow(["address", "name", "format", "file"])
    writer.writerows(sorted(rows))

# Keep only genuine printable text. Occurrences are preserved separately so the
# main strings index is unique and searchable without losing source locations.
string_occurrences = set()
for path in primary_root.rglob("function_*.c"):
    rel = path.relative_to(root).as_posix()
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        continue
    for line_no, line in enumerate(lines, 1):
        for token in re.findall(r'"(?:\\.|[^"\\])*"', line):
            try:
                value = ast.literal_eval(token)
            except (SyntaxError, ValueError):
                continue
            if not isinstance(value, str):
                continue
            value = value.strip()
            if len(value) < 4 or "\ufffd" in value:
                continue
            if any(not (char.isprintable() or char in "\t\r\n") for char in value):
                continue
            if not any(char.isalnum() for char in value):
                continue
            if len(set(value)) == 1:
                continue
            string_occurrences.add((value, rel, line_no))

locations = defaultdict(list)
for value, rel, line_no in string_occurrences:
    locations[value].append((rel, line_no))

with (out / "strings.tsv").open("w", newline="", encoding="utf-8") as stream:
    writer = csv.writer(stream, delimiter="\t")
    writer.writerow(["string", "occurrence_count"])
    for value in sorted(locations, key=str.casefold):
        writer.writerow([value.replace("\t", " ").replace("\n", "\n"), len(locations[value])])

with (out / "string-occurrences.tsv").open("w", newline="", encoding="utf-8") as stream:
    writer = csv.writer(stream, delimiter="\t")
    writer.writerow(["string", "file", "line"])
    for value in sorted(locations, key=str.casefold):
        for rel, line_no in sorted(locations[value]):
            writer.writerow([value.replace("\t", " ").replace("\n", "\n"), rel, line_no])

# Build direct-call edges from Ghidra's emitted C identifiers. A target is
# accepted only when its known function symbol appears in call-expression form.
# This deliberately excludes bare address mentions and indirect function pointers.
name_to_function = {}
function_by_path = {rel: (address, name, kind) for address, (name, rel, kind) in functions.items()}
for address, (name, rel, kind) in functions.items():
    if kind == "C" and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
        name_to_function[name] = (address, name, rel)

# Match candidate C call expressions once per line, then resolve names by dictionary lookup.
# This scales with source size instead of compiling a huge alternation of all symbols.
call_pattern = re.compile(r"(?<![A-Za-z0-9_])([A-Za-z_][A-Za-z0-9_]*)\s*\(")
call_edges = set()
if call_pattern:
    for path in root.rglob("function_*.c"):
        source_rel = path.relative_to(root).as_posix()
        source_info = function_by_path.get(source_rel)
        if source_info is None:
            continue
        source_address, source_name, _ = source_info
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for line_no, line in enumerate(lines, 1):
            for match in call_pattern.finditer(line):
                target = name_to_function.get(match.group(1))
                if target is None:
                    continue
                target_address, target_name, target_file = target
                if target_address == source_address:
                    continue
                call_edges.add((source_address, source_name, source_rel,
                                target_address, target_name, target_file,
                                line_no, match.start() + 1))

# Ghidra's reference manager can resolve call targets not visible as named C calls.
ghidra_edges = set()
for path in primary_root.rglob("*-ghidra-call-references.tsv"):
    try:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            fields = line.split("\t")
            if len(fields) != 6:
                continue
            source_address, source_name, target_address, target_name, instruction, ref_type = fields
            source_address = source_address.lower().removeprefix("0x")
            target_address = target_address.lower().removeprefix("0x")
            source_info = functions.get(source_address)
            target_info = functions.get(target_address)
            if source_info is None or target_info is None:
                continue
            ghidra_edges.add((source_address, source_name, source_info[1],
                              target_address, target_name, target_info[1],
                              instruction, ref_type))
    except OSError:
        continue

with (out / "references-ghidra.tsv").open("w", newline="", encoding="utf-8") as stream:
    writer = csv.writer(stream, delimiter="\t")
    writer.writerow(["source_address", "source_name", "source_file",
                     "target_address", "target_name", "target_file",
                     "instruction_address", "reference_type"])
    writer.writerows(sorted(ghidra_edges))

with (out / "references.tsv").open("w", newline="", encoding="utf-8") as stream:
    writer = csv.writer(stream, delimiter="\t")
    writer.writerow(["source_address", "source_name", "source_file",
                     "target_address", "target_name", "target_file",
                     "line", "column", "kind"])
    for edge in sorted(call_edges):
        writer.writerow([*edge, "direct_call"])

(out / "README.txt").write_text(
    "SEARCH INDEX\n\n"
    "functions.tsv: function address, Ghidra name, output format, and file.\n"
    "strings.tsv: unique printable string literals and occurrence counts.\n"
    "string-occurrences.tsv: every retained string's source file and line.\n"
    "references.tsv: direct calls between known Ghidra C function symbols, "
    "with source line and column.\n"
    "references-ghidra.tsv: call references resolved by Ghidra, including "
    "some indirect calls when analysis resolves their targets.\n"
    "binary-functions.tsv: per-function records from independently decompiled "
    "embedded Mach-O images; kept separate because addresses can overlap.\n"
    "binary-index-summary.txt: count of imported embedded-binary function records.\n\n"
    "recovered-functions.tsv: separate control-flow and dispatcher recovery views, with source binary and stage.\\n\\n"
    "String filtering removes control/binary-corrupted literals, replacement "
    "characters, punctuation-only values, and trivial repeated-character values. "
    "Strings not emitted in Ghidra C are outside this index.\n"
    "Indirect calls, unresolved pointers, and calls omitted by decompilation "
    "cannot be represented as confirmed edges here.\n",
    encoding="utf-8",
)

# Index recovered C views separately. Never mix them into the raw primary
# function/string/call indexes: each recovered stage intentionally duplicates
# function addresses and source files, and embedded images can overlap too.
binary_root = root / "14-binary-decompilation"
manifest = binary_root / "binary-manifest.tsv"
binary_labels = {}
if manifest.is_file():
    with manifest.open(newline="", encoding="utf-8") as stream:
        for binary in csv.DictReader(stream, delimiter="\t"):
            binary_labels[binary.get("output", "")] = binary.get("path", "") or binary.get("output", "")

recovered_rows = []
stage_dirs = sorted(root.rglob("control-flow-recovery")) + sorted(root.rglob("dispatcher-recovery"))
for stage_dir in stage_dirs:
    if not stage_dir.is_dir():
        continue
    stage = stage_dir.name
    parts = stage_dir.relative_to(root).parts
    if "14-binary-decompilation" in parts:
        pos = parts.index("14-binary-decompilation")
        binary_id = parts[pos + 1] if pos + 1 < len(parts) else ""
        binary = binary_labels.get(binary_id, binary_id)
    else:
        binary = "primary"
    for path in sorted(stage_dir.rglob("function_*.c")):
        try:
            first = path.open(encoding="utf-8", errors="replace").readline().strip()
        except OSError:
            continue
        match = HEADER.match(first)
        if not match:
            continue
        name, address = match.groups()
        address = address.lower().removeprefix("0x")
        recovered_rows.append((binary, stage, address, name,
                               path.relative_to(root).as_posix()))

with (out / "recovered-functions.tsv").open("w", newline="", encoding="utf-8") as stream:
    writer = csv.writer(stream, delimiter="\t")
    writer.writerow(["binary", "stage", "address", "name", "file"])
    writer.writerows(sorted(recovered_rows))

# Index independently decompiled embedded Mach-O binaries. Keep this separate
# from the primary executable index because virtual addresses can overlap
# between different Mach-O images.
binary_root = root / "14-binary-decompilation"
manifest = binary_root / "binary-manifest.tsv"
binary_rows = []
if manifest.is_file():
    with manifest.open(newline="", encoding="utf-8") as stream:
        for binary in csv.DictReader(stream, delimiter="\t"):
            folder = binary.get("output", "")
            function_index = binary_root / folder / "functions.tsv"
            if not function_index.is_file():
                continue
            with function_index.open(newline="", encoding="utf-8") as function_stream:
                for function in csv.DictReader(function_stream, delimiter="\t"):
                    binary_rows.append((
                        binary.get("path", ""),
                        function.get("address", ""),
                        function.get("name", ""),
                        function.get("status", ""),
                        function.get("file", ""),
                        binary.get("status", ""),
                    ))

with (out / "binary-functions.tsv").open("w", newline="", encoding="utf-8") as stream:
    writer = csv.writer(stream, delimiter="\t")
    writer.writerow(["binary", "address", "name", "function_status", "file", "binary_status"])
    writer.writerows(sorted(binary_rows))

with (out / "binary-index-summary.txt").open("w", encoding="utf-8") as stream:
    stream.write(f"Embedded binary function records: {len(binary_rows)}\n")
    stream.write(f"Manifest present: {manifest.is_file()}\n")
    if manifest.is_file():
        stream.write(f"Manifest binary records: {sum(1 for _ in csv.DictReader(manifest.open(encoding='utf-8'), delimiter=chr(9)))}\n")

print(f"Indexed {len(rows)} functions, {len(locations)} unique strings "
      f"({len(string_occurrences)} occurrences), {len(call_edges)} C-level direct calls, "
      f"and {len(ghidra_edges)} Ghidra-resolved call references.")
