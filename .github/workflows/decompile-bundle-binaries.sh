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
active=0
expected=0
process_binary() {
  local path="$1" arch="$2" encrypted="$3" safe="$4"
  local dest="$OUT/$safe" binary="$APP/$path" project="binary_$safe"
  local c_count asm_count status
  mkdir -p "$dest"
  if [[ "$encrypted" == "true" ]]; then
    printf '%s\tSKIP_ENCRYPTED\t%s\t0\t0\t%s\n' "$path" "$arch" "$safe" > "$dest/manifest-row.tsv"
    return 0
  fi
  if [[ ! -f "$binary" ]]; then
    printf '%s\tMISSING\t%s\t0\t0\t%s\n' "$path" "$arch" "$safe" > "$dest/manifest-row.tsv"
    return 0
  fi
  echo "Decompiling bundled Mach-O: $path"
  # Two concurrent Ghidra processes, one analysis thread each, use both runner cores.
  if DEO_BINARY_OUT="$dest" timeout 20m "$GHIDRA" "$PROJECTS" "$project" -import "$binary" -overwrite -max-cpu 1 -analysisTimeoutPerFile 1200 -scriptPath "$SCRIPT_DIR" -postScript DeofBinary.java > "$dest/ghidra.log" 2>&1; then
    c_count="$(find "$dest/functions" -type f -name '*.c' 2>/dev/null | wc -l)"
    asm_count="$(find "$dest/functions" -type f -name '*.asm' 2>/dev/null | wc -l)"
    status="COMPLETE"
    [[ -s "$dest/summary.tsv" ]] || status="NO_SUMMARY"
    if [[ "$status" == "COMPLETE" && "$asm_count" -gt 0 ]]; then
      status="COMPLETE_WITH_ASSEMBLY_FALLBACK"
    fi
    if [[ -s "$dest/summary.tsv" ]] && grep -q 
  else
    printf '%s\tFAILED\t%s\t0\t0\t%s\n' "$path" "$arch" "$safe" > "$dest/manifest-row.tsv"
    echo "WARNING: Ghidra failed for $path; continuing. See $dest/ghidra.log" >&2
  fi
  return 0
}
while IFS=
  [[ "$path" == "$PRIMARY" ]] && continue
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
  [[ -n "$row" ]] && cat "$row" >> "$OUT/binary-manifest.tsv"
done < <(find "$OUT" -mindepth 2 -maxdepth 2 -name manifest-row.tsv -type f | sort)

python3 - "$OUT/binary-manifest.tsv" "$expected" <<'PY'
import csv, sys
with open(sys.argv[1], newline="", encoding="utf-8") as stream:
    rows = list(csv.DictReader(stream, delimiter="\t"))
expected = int(sys.argv[2])
if len(rows) != expected:
    raise SystemExit(f"Embedded binary manifest mismatch: expected {expected} rows, found {len(rows)}")
PY

python3 - "$OUT/binary-manifest.tsv" "$OUT/summary.txt" <<'PY'
import csv, sys
with open(sys.argv[1], newline="", encoding="utf-8") as stream:
    rows = list(csv.DictReader(stream, delimiter="\t"))
counts = {}
for row in rows:
    counts[row["status"]] = counts.get(row["status"], 0) + 1
with open(sys.argv[2], "w", encoding="utf-8") as stream:
    stream.write("Independent bundled-binary decompilation\\n")
    for status in sorted(counts):
        stream.write(f"{status}: {counts[status]}\\n")
    stream.write(f"Total: {len(rows)}\\n")
PY
\tCANCELLED
  else
    printf '%s\tFAILED\t%s\t0\t0\t%s\n' "$path" "$arch" "$safe" > "$dest/manifest-row.tsv"
    echo "WARNING: Ghidra failed for $path; continuing. See $dest/ghidra.log" >&2
  fi
  return 0
}
while IFS=$'\t' read -r path sha size arch filetype uuid segments sections libraries rpaths encrypted; do
  [[ "$path" == "path" || -z "$path" ]] && continue
  [[ "$path" == "$PRIMARY" ]] && continue
  [[ -n "${seen[$path]:-}" ]] && continue
  seen["$path"]=1
  safe="$(printf '%s' "$path" | sha256sum | cut -c1-12)"
  process_binary "$path" "$arch" "$encrypted" "$safe" &
  active=$((active + 1))
  if (( active >= 2 )); then
    wait -n || true
    active=$((active - 1))
  fi
done < "$INV"
while (( active > 0 )); do
  wait -n || true
  active=$((active - 1))
done
while IFS= read -r row; do
  [[ -n "$row" ]] && cat "$row" >> "$OUT/binary-manifest.tsv"
done < <(find "$OUT" -mindepth 2 -maxdepth 2 -name manifest-row.tsv -type f | sort)

python3 - "$OUT/binary-manifest.tsv" "$OUT/summary.txt" <<'PY'
import csv, sys
with open(sys.argv[1], newline="", encoding="utf-8") as stream:
    rows = list(csv.DictReader(stream, delimiter="\t"))
counts = {}
for row in rows:
    counts[row["status"]] = counts.get(row["status"], 0) + 1
with open(sys.argv[2], "w", encoding="utf-8") as stream:
    stream.write("Independent bundled-binary decompilation\\n")
    for status in sorted(counts):
        stream.write(f"{status}: {counts[status]}\\n")
    stream.write(f"Total: {len(rows)}\\n")
PY
 "$dest/summary.tsv"; then
      status="PARTIAL_CANCELLED"
    fi
    printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$path" "$status" "$arch" "$c_count" "$asm_count" "$safe" > "$dest/manifest-row.tsv"
  else
    printf '%s\tFAILED\t%s\t0\t0\t%s\n' "$path" "$arch" "$safe" > "$dest/manifest-row.tsv"
    echo "WARNING: Ghidra failed for $path; continuing. See $dest/ghidra.log" >&2
  fi
  return 0
}
while IFS=$'\t' read -r path sha size arch filetype uuid segments sections libraries rpaths encrypted; do
  [[ "$path" == "path" || -z "$path" ]] && continue
  [[ "$path" == "$PRIMARY" ]] && continue
  [[ -n "${seen[$path]:-}" ]] && continue
  seen["$path"]=1
  safe="$(printf '%s' "$path" | sha256sum | cut -c1-12)"
  process_binary "$path" "$arch" "$encrypted" "$safe" &
  active=$((active + 1))
  if (( active >= 2 )); then
    wait -n || true
    active=$((active - 1))
  fi
done < "$INV"
while (( active > 0 )); do
  wait -n || true
  active=$((active - 1))
done
while IFS= read -r row; do
  [[ -n "$row" ]] && cat "$row" >> "$OUT/binary-manifest.tsv"
done < <(find "$OUT" -mindepth 2 -maxdepth 2 -name manifest-row.tsv -type f | sort)

python3 - "$OUT/binary-manifest.tsv" "$OUT/summary.txt" <<'PY'
import csv, sys
with open(sys.argv[1], newline="", encoding="utf-8") as stream:
    rows = list(csv.DictReader(stream, delimiter="\t"))
counts = {}
for row in rows:
    counts[row["status"]] = counts.get(row["status"], 0) + 1
with open(sys.argv[2], "w", encoding="utf-8") as stream:
    stream.write("Independent bundled-binary decompilation\\n")
    for status in sorted(counts):
        stream.write(f"{status}: {counts[status]}\\n")
    stream.write(f"Total: {len(rows)}\\n")
PY
\t' read -r path arch encrypted; do
  [[ -z "$path" ]] && continue
  [[ "$path" == "$PRIMARY" ]] && continue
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
done < "$INV"
while (( active > 0 )); do
  wait -n || true
  active=$((active - 1))
done
while IFS= read -r row; do
  [[ -n "$row" ]] && cat "$row" >> "$OUT/binary-manifest.tsv"
done < <(find "$OUT" -mindepth 2 -maxdepth 2 -name manifest-row.tsv -type f | sort)

python3 - "$OUT/binary-manifest.tsv" "$expected" <<'PY'
import csv, sys
with open(sys.argv[1], newline="", encoding="utf-8") as stream:
    rows = list(csv.DictReader(stream, delimiter="\t"))
expected = int(sys.argv[2])
if len(rows) != expected:
    raise SystemExit(f"Embedded binary manifest mismatch: expected {expected} rows, found {len(rows)}")
PY

python3 - "$OUT/binary-manifest.tsv" "$OUT/summary.txt" <<'PY'
import csv, sys
with open(sys.argv[1], newline="", encoding="utf-8") as stream:
    rows = list(csv.DictReader(stream, delimiter="\t"))
counts = {}
for row in rows:
    counts[row["status"]] = counts.get(row["status"], 0) + 1
with open(sys.argv[2], "w", encoding="utf-8") as stream:
    stream.write("Independent bundled-binary decompilation\\n")
    for status in sorted(counts):
        stream.write(f"{status}: {counts[status]}\\n")
    stream.write(f"Total: {len(rows)}\\n")
PY
\tCANCELLED
  else
    printf '%s\tFAILED\t%s\t0\t0\t%s\n' "$path" "$arch" "$safe" > "$dest/manifest-row.tsv"
    echo "WARNING: Ghidra failed for $path; continuing. See $dest/ghidra.log" >&2
  fi
  return 0
}
while IFS=$'\t' read -r path sha size arch filetype uuid segments sections libraries rpaths encrypted; do
  [[ "$path" == "path" || -z "$path" ]] && continue
  [[ "$path" == "$PRIMARY" ]] && continue
  [[ -n "${seen[$path]:-}" ]] && continue
  seen["$path"]=1
  safe="$(printf '%s' "$path" | sha256sum | cut -c1-12)"
  process_binary "$path" "$arch" "$encrypted" "$safe" &
  active=$((active + 1))
  if (( active >= 2 )); then
    wait -n || true
    active=$((active - 1))
  fi
done < "$INV"
while (( active > 0 )); do
  wait -n || true
  active=$((active - 1))
done
while IFS= read -r row; do
  [[ -n "$row" ]] && cat "$row" >> "$OUT/binary-manifest.tsv"
done < <(find "$OUT" -mindepth 2 -maxdepth 2 -name manifest-row.tsv -type f | sort)

python3 - "$OUT/binary-manifest.tsv" "$OUT/summary.txt" <<'PY'
import csv, sys
with open(sys.argv[1], newline="", encoding="utf-8") as stream:
    rows = list(csv.DictReader(stream, delimiter="\t"))
counts = {}
for row in rows:
    counts[row["status"]] = counts.get(row["status"], 0) + 1
with open(sys.argv[2], "w", encoding="utf-8") as stream:
    stream.write("Independent bundled-binary decompilation\\n")
    for status in sorted(counts):
        stream.write(f"{status}: {counts[status]}\\n")
    stream.write(f"Total: {len(rows)}\\n")
PY
 "$dest/summary.tsv"; then
      status="PARTIAL_CANCELLED"
    fi
    printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$path" "$status" "$arch" "$c_count" "$asm_count" "$safe" > "$dest/manifest-row.tsv"
  else
    printf '%s\tFAILED\t%s\t0\t0\t%s\n' "$path" "$arch" "$safe" > "$dest/manifest-row.tsv"
    echo "WARNING: Ghidra failed for $path; continuing. See $dest/ghidra.log" >&2
  fi
  return 0
}
while IFS=$'\t' read -r path sha size arch filetype uuid segments sections libraries rpaths encrypted; do
  [[ "$path" == "path" || -z "$path" ]] && continue
  [[ "$path" == "$PRIMARY" ]] && continue
  [[ -n "${seen[$path]:-}" ]] && continue
  seen["$path"]=1
  safe="$(printf '%s' "$path" | sha256sum | cut -c1-12)"
  process_binary "$path" "$arch" "$encrypted" "$safe" &
  active=$((active + 1))
  if (( active >= 2 )); then
    wait -n || true
    active=$((active - 1))
  fi
done < "$INV"
while (( active > 0 )); do
  wait -n || true
  active=$((active - 1))
done
while IFS= read -r row; do
  [[ -n "$row" ]] && cat "$row" >> "$OUT/binary-manifest.tsv"
done < <(find "$OUT" -mindepth 2 -maxdepth 2 -name manifest-row.tsv -type f | sort)

python3 - "$OUT/binary-manifest.tsv" "$OUT/summary.txt" <<'PY'
import csv, sys
with open(sys.argv[1], newline="", encoding="utf-8") as stream:
    rows = list(csv.DictReader(stream, delimiter="\t"))
counts = {}
for row in rows:
    counts[row["status"]] = counts.get(row["status"], 0) + 1
with open(sys.argv[2], "w", encoding="utf-8") as stream:
    stream.write("Independent bundled-binary decompilation\\n")
    for status in sorted(counts):
        stream.write(f"{status}: {counts[status]}\\n")
    stream.write(f"Total: {len(rows)}\\n")
PY
