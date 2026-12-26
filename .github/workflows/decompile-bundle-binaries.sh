#!/usr/bin/env bash
set -Eeuo pipefail
APP="${1:?app bundle path}"
PRIMARY="${2:?primary executable name}"
OUT="${3:?output directory}"
PROJECTS="${4:?Ghidra project directory}"
INV="$(dirname "$OUT")/13-deobfuscation/mach-o-inventory.tsv"
GHIDRA="$HOME/.ghidra/support/analyzeHeadless"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$OUT" "$PROJECTS"
[[ -s "$INV" ]] || { echo "Missing Mach-O inventory: $INV" >&2; exit 1; }
[[ -x "$GHIDRA" ]] || { echo "Ghidra headless not found: $GHIDRA" >&2; exit 1; }
printf 'path\tstatus\tarchitecture\tc_functions\tasm_fallback\toutput\n' > "$OUT/binary-manifest.tsv"
declare -A seen=()
while IFS=$'\t' read -r path sha size arch filetype uuid segments sections libraries rpaths encrypted; do
  [[ "$path" == "path" || -z "$path" ]] && continue
  [[ "$path" == "$PRIMARY" ]] && continue
  [[ -n "${seen[$path]:-}" ]] && continue
  seen["$path"]=1
  safe="$(printf '%s' "$path" | sha256sum | cut -c1-12)"
  dest="$OUT/$safe"
  mkdir -p "$dest"
  if [[ "$encrypted" == "true" ]]; then
    printf '%s\tSKIP_ENCRYPTED\t%s\t0\t0\t%s\n' "$path" "$arch" "$safe" >> "$OUT/binary-manifest.tsv"
    continue
  fi
  binary="$APP/$path"
  if [[ ! -f "$binary" ]]; then
    printf '%s\tMISSING\t%s\t0\t0\t%s\n' "$path" "$arch" "$safe" >> "$OUT/binary-manifest.tsv"
    continue
  fi
  echo "Decompiling bundled Mach-O: $path"
  project="binary_$safe"
  if DEO_BINARY_OUT="$dest" timeout 12m "$GHIDRA" "$PROJECTS" "$project" -import "$binary" -overwrite -max-cpu 2 -analysisTimeoutPerFile 600 -scriptPath "$SCRIPT_DIR" -postScript DeofBinary.java > "$dest/ghidra.log" 2>&1; then
    c_count="$(find "$dest/functions" -type f -name '*.c' 2>/dev/null | wc -l)"
    asm_count="$(find "$dest/functions" -type f -name '*.asm' 2>/dev/null | wc -l)"
    status="COMPLETE"
    [[ -s "$dest/summary.tsv" ]] || status="NO_SUMMARY"
    printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$path" "$status" "$arch" "$c_count" "$asm_count" "$safe" >> "$OUT/binary-manifest.tsv"
  else
    printf '%s\tFAILED\t%s\t0\t0\t%s\n' "$path" "$arch" "$safe" >> "$OUT/binary-manifest.tsv"
    echo "WARNING: Ghidra failed for $path; continuing. See $dest/ghidra.log" >&2
  fi
done < "$INV"

python3 - "$OUT/binary-manifest.tsv" "$OUT/summary.txt" <<'PY'
import csv, sys
with open(sys.argv[1], newline="", encoding="utf-8") as stream:
    rows = list(csv.DictReader(stream, delimiter="\\t"))
counts = {}
for row in rows:
    counts[row["status"]] = counts.get(row["status"], 0) + 1
with open(sys.argv[2], "w", encoding="utf-8") as stream:
    stream.write("Independent bundled-binary decompilation\\n")
    for status in sorted(counts):
        stream.write(f"{status}: {counts[status]}\\n")
    stream.write(f"Total: {len(rows)}\\n")
PY
