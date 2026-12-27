#!/usr/bin/env bash
set -Eeuo pipefail
APP="${1:?app bundle path}"
PRIMARY="${2:?primary executable name}"
OUT="${3:?output directory}"
PROJECTS="${4:?Ghidra project directory}"
FILTER="${5:-}"
MAX_CPU="${DEO_MAX_CPU:-1}"
BINARY_TIMEOUT="${DEO_BINARY_TIMEOUT:-20m}"
LARGE_BINARY_THRESHOLD_BYTES="${DEO_LARGE_BINARY_THRESHOLD_BYTES:-52428800}"
DEFAULT_ANALYSIS_TIMEOUT="${DEO_ANALYSIS_TIMEOUT_PER_FILE:-1200}"
LARGE_BINARY_ANALYSIS_TIMEOUT="${DEO_LARGE_BINARY_ANALYSIS_TIMEOUT:-900}"
INV="$(dirname "$OUT")/13-deobfuscation/binary-format-inventory.tsv"
GHIDRA="$HOME/.ghidra/support/analyzeHeadless"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$OUT" "$PROJECTS"
[[ -s "$INV" ]] || { echo "Missing native-binary inventory: $INV" >&2; exit 1; }
[[ -x "$GHIDRA" ]] || { echo "Ghidra headless not found: $GHIDRA" >&2; exit 1; }

if [[ -n "$FILTER" ]]; then
  FILTER_ID="$(printf '%s' "$FILTER" | sha256sum | cut -c1-12)"
  MANIFEST="$OUT/binary-manifest-$FILTER_ID.tsv"
  SUMMARY="$OUT/summary-$FILTER_ID.txt"
else
  MANIFEST="$OUT/binary-manifest.tsv"
  SUMMARY="$OUT/summary.txt"
fi
printf 'path\tstatus\tarchitecture\tc_functions\tasm_fallback\toutput\n' > "$MANIFEST"
declare -A seen=()
active=0
expected=0

process_binary() {
  local path="$1" arch="$2" encrypted="$3" safe="$4"
  local dest="$OUT/$safe" binary="$APP/$path" project="binary_$safe"
  local c_count asm_count status rc index_count all_functions_processed binary_size analysis_timeout
  mkdir -p "$dest/functions"

  if [[ "$encrypted" == "true" ]]; then
    printf '%s\tSKIP_ENCRYPTED\t%s\t0\t0\t%s\n' "$path" "$arch" "$safe" > "$dest/manifest-row.tsv"
    return 0
  fi
  if [[ ! -f "$binary" ]]; then
    printf '%s\tMISSING\t%s\t0\t0\t%s\n' "$path" "$arch" "$safe" > "$dest/manifest-row.tsv"
    return 0
  fi

  binary_size="$(stat -c %s "$binary")"
  analysis_timeout="$DEFAULT_ANALYSIS_TIMEOUT"
  if (( binary_size >= LARGE_BINARY_THRESHOLD_BYTES )); then
    analysis_timeout="$LARGE_BINARY_ANALYSIS_TIMEOUT"
  fi
  echo "Decompiling bundled native binary: $path ($(numfmt --to=iec-i --suffix=B "$binary_size")); Ghidra per-file analysis budget: ${analysis_timeout}s; total budget: $BINARY_TIMEOUT"
  rc=0
  if DEO_BINARY_OUT="$dest" timeout --signal=TERM --kill-after=30s "$BINARY_TIMEOUT" "$GHIDRA" "$PROJECTS" "$project" \
      -import "$binary" -overwrite -max-cpu "$MAX_CPU" -analysisTimeoutPerFile "$analysis_timeout" \
      -scriptPath "$SCRIPT_DIR" -postScript DeofBinary.java > "$dest/ghidra.log" 2>&1; then
    rc=0
  else
    rc=$?
  fi

  c_count="$(find "$dest/functions" -type f -name '*.c' 2>/dev/null | wc -l)"
  asm_count="$(find "$dest/functions" -type f -name '*.asm' 2>/dev/null | wc -l)"
  index_count=0
  if [[ -s "$dest/functions.tsv" ]]; then
    index_count="$(awk 'END {print (NR > 1 ? NR - 1 : 0)}' "$dest/functions.tsv")"
  fi
  # A timeout after the final function was processed is a finalization timeout,
  # not a partial decompilation. Read the atomic checkpoint written by Ghidra.
  all_functions_processed=false
  if [[ -s "$dest/progress.tsv" ]]; then
    all_functions_processed="$(python3 - "$dest/progress.tsv" <<'PY'
import csv, sys
try:
    with open(sys.argv[1], newline="", encoding="utf-8") as stream:
        row = next(csv.DictReader(stream, delimiter="\t"))
    processed, total = int(row["processed"]), int(row["total"])
    print("true" if total > 0 and processed == total else "false")
except (OSError, StopIteration, KeyError, TypeError, ValueError):
    print("false")
PY
)"
  fi

  if (( rc == 0 )); then
    status="COMPLETE"
    [[ -s "$dest/summary.tsv" ]] || status="NO_SUMMARY"
    if [[ "$status" == "COMPLETE" && "$asm_count" -gt 0 ]]; then
      status="COMPLETE_WITH_ASSEMBLY_FALLBACK"
    fi
  elif (( rc == 124 || rc == 137 )); then
    if [[ "$all_functions_processed" == "true" ]]; then
      status="TIMEOUT_FINALIZATION"
    elif (( c_count + asm_count > 0 || index_count > 0 )); then
      status="TIMEOUT_PARTIAL"
    elif [[ -s "$dest/decompiler-script-started.txt" ]]; then
      status="TIMEOUT_DECOMPILATION_NO_OUTPUT"
    else
      status="TIMEOUT_BEFORE_DECOMPILER_SCRIPT"
    fi
  elif (( c_count + asm_count > 0 || index_count > 0 )); then
    status="FAILED_PARTIAL"
  else
    status="FAILED"
  fi
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$path" "$status" "$arch" "$c_count" "$asm_count" "$safe" > "$dest/manifest-row.tsv"
  if (( rc != 0 )); then
    echo "WARNING: Ghidra exited with status $rc for $path ($status); preserved $c_count C and $asm_count assembly files. See $dest/ghidra.log" >&2
  fi
  return 0
}

# Parse the inventory as TSV without Bash collapsing empty tab-separated fields.
while IFS=$'\t' read -r path arch encrypted; do
  [[ -z "$path" ]] && continue
  [[ "$path" == "$PRIMARY" ]] && continue
  [[ -n "$FILTER" && "$path" != "$FILTER" ]] && continue
  [[ -n "${seen[$path]:-}" ]] && continue
  seen["$path"]=1
  expected=$((expected + 1))
  safe="$(printf '%s' "$path" | sha256sum | cut -c1-12)"
  process_binary "$path" "$arch" "$encrypted" "$safe" &
  active=$((active + 1))
  if (( active >= 2 )); then
    wait -n || true
    active=$((active - 1))
  fi
done < <(python3 - "$INV" <<'PY'
import csv, sys
with open(sys.argv[1], newline="", encoding="utf-8") as stream:
    for row in csv.DictReader(stream, delimiter="\t"):
        fields = (row.get("path", ""), row.get("architecture", "unknown") or "unknown",
                  row.get("encrypted", "unknown") or "unknown")
        print("\t".join(fields))
PY
)

while (( active > 0 )); do
  wait -n || true
  active=$((active - 1))
done

while IFS= read -r row; do
  [[ -n "$row" ]] && cat "$row" >> "$MANIFEST"
done < <(find "$OUT" -mindepth 2 -maxdepth 2 -name manifest-row.tsv -type f | sort)

python3 - "$MANIFEST" "$expected" "$SUMMARY" <<'PY'
import csv, sys
manifest, expected, summary = sys.argv[1:]
with open(manifest, newline="", encoding="utf-8") as stream:
    rows = list(csv.DictReader(stream, delimiter="\t"))
expected = int(expected)
if len(rows) != expected:
    raise SystemExit(f"Embedded binary manifest mismatch: expected {expected} rows, found {len(rows)}")
counts = {}
for row in rows:
    counts[row["status"]] = counts.get(row["status"], 0) + 1
with open(summary, "w", encoding="utf-8") as stream:
    stream.write("Independent bundled-binary decompilation\n")
    for status in sorted(counts):
        stream.write(f"{status}: {counts[status]}\n")
    stream.write(f"Total: {len(rows)}\n")
PY
