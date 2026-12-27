#!/usr/bin/env bash
set -Eeuo pipefail

AN="${1:?Usage: merge.sh <app-name>}"
W="$PWD/wf"
O="$W/out"
mkdir -p "$O/15-Full-App-Bundle" "$O/09-ghidra"

[[ -d "$W/out" ]] || { echo "ERROR: Prepared output directory is missing" >&2; exit 1; }
[[ -d "$W/full" ]] || { echo "ERROR: Full app bundle artifact is missing" >&2; exit 1; }
[[ -d "$W/d" ]] || { echo "ERROR: Decompiled worker artifacts are missing" >&2; exit 1; }

cp -a "$W/full/." "$O/15-Full-App-Bundle/"
cp -a "$W/d/." "$O/09-ghidra/"

CFILES=$(find "$O/09-ghidra" -type f -name '*.c' | wc -l)
if [[ "$CFILES" -eq 0 ]]; then
  echo "ERROR: No decompiled C source files were produced by the workers." >&2
  find "$O/09-ghidra" -maxdepth 2 -type f -print >&2
  exit 1
fi

# Rebuild the embedded-binary manifest from isolated per-binary matrix artifacts.
python3 .github/workflows/merge-binary-manifest.py "$O/14-binary-decompilation"

# Apply the same conservative recovery passes to every completed embedded native binary.
# Raw per-binary Ghidra C remains untouched under each binary's functions/ directory.
python3 .github/workflows/recover-bundle-binaries.py "$O/14-binary-decompilation"

# Produce a separate conservative control-flow-recovered view; preserve raw Ghidra C.
python3 .github/workflows/recover-control-flow.py "$O/09-ghidra" "$O/13-deobfuscation/control-flow-recovery"
# Recover only provably linear switch-dispatcher flattening into a separate view.
python3 .github/workflows/recover-dispatcher.py "$O/13-deobfuscation/control-flow-recovery" "$O/13-deobfuscation/dispatcher-recovery"

# Build searchable function, string, and candidate-reference indexes from the merged output.
python3 .github/workflows/build-index.py "$O"
# Preserve per-worker summaries, skipped-function details, and raw Ghidra logs.
SUMMARY="$O/10-decompilation-diagnostics"
mkdir -p "$SUMMARY"
find "$O/09-ghidra" -maxdepth 1 -type f \( -name '_slice-*-summary.txt' -o -name '_slice-*-failed-functions.tsv' -o -name '_slice-*-fallback-functions.tsv' -o -name '_slice-*-decompile.log' \) -exec cp -t "$SUMMARY" {} +
SUMMARY_COUNT=$(find "$SUMMARY" -maxdepth 1 -name '_slice-*-summary.txt' | wc -l)
if [[ "$SUMMARY_COUNT" -eq 0 ]]; then
  echo "ERROR: No worker diagnostics were collected; refusing to label decompilation complete." >&2
  exit 1
fi
# Count only the exact completion-marker filenames. The broader _slice-[0-9]*.txt
# pattern also matches summary files such as _slice-0-summary.txt.
WORKER_COUNT=$(find "$O/09-ghidra" -maxdepth 1 -type f -regextype posix-extended -regex '.*/_slice-[0-9]+\.txt' | wc -l)
if [[ "$SUMMARY_COUNT" -ne "$WORKER_COUNT" ]]; then
  echo "ERROR: Expected $WORKER_COUNT worker summaries but found $SUMMARY_COUNT." >&2
  exit 1
fi
REQUESTED_COUNT=$(awk -F= '/^requested=/{n+=$2} END{print n+0}' "$SUMMARY"/*-summary.txt)
COMPLETED_COUNT=$(awk -F= '/^completed=/{n+=$2} END{print n+0}' "$SUMMARY"/*-summary.txt)
FALLBACK_COUNT=$(awk -F= '/^fallback=/{n+=$2} END{print n+0}' "$SUMMARY"/*-summary.txt)
FAILED_COUNT=$(awk -F= '/^failed=/{n+=$2} END{print n+0}' "$SUMMARY"/*-summary.txt)
MISSING_COUNT=$(awk -F= '/^missing=/{n+=$2} END{print n+0}' "$SUMMARY"/*-summary.txt)
FALLBACK_DETAIL_COUNT=$(find "$SUMMARY" -maxdepth 1 -type f -name '_slice-*-fallback-functions.tsv' -print0 | xargs -0 -r cat | awk 'NF {n++} END {print n+0}')
if [[ "$FALLBACK_DETAIL_COUNT" -ne "$FALLBACK_COUNT" ]]; then
  echo "ERROR: Worker summaries report $FALLBACK_COUNT assembly fallbacks but only $FALLBACK_DETAIL_COUNT detail records were preserved." >&2
  exit 1
fi
if [[ "$FAILED_COUNT" -eq 0 && "$MISSING_COUNT" -eq 0 && "$FALLBACK_COUNT" -eq 0 && "$COMPLETED_COUNT" -eq "$REQUESTED_COUNT" ]]; then
  DECOMPILATION_STATUS="complete"
elif [[ "$FAILED_COUNT" -eq 0 && "$MISSING_COUNT" -eq 0 && $((COMPLETED_COUNT + FALLBACK_COUNT)) -eq "$REQUESTED_COUNT" ]]; then
  DECOMPILATION_STATUS="covered_with_assembly_fallback"
else
  DECOMPILATION_STATUS="partial"
fi
{
  printf 'decompilation_status=%s\n' "$DECOMPILATION_STATUS"
  printf 'workers=%s\n' "$WORKER_COUNT"
  printf 'requested_functions=%s\n' "$REQUESTED_COUNT"
  printf 'completed_functions=%s\n' "$COMPLETED_COUNT"
  printf 'assembly_fallback_functions=%s\n' "$FALLBACK_COUNT"
  printf 'assembly_fallback_detail_records=%s\n' "$FALLBACK_DETAIL_COUNT"
  printf 'failed_functions=%s\n' "$FAILED_COUNT"
  printf 'missing_functions=%s\n' "$MISSING_COUNT"
} > "$SUMMARY/overall-summary.txt"

cat > "$O/START-HERE-GUIDE.txt" <<TXT
=====================================================
  IPA ANALYSIS BUNDLE — START HERE
=====================================================

15-Full-App-Bundle/
  Original app bundle contents copied from the IPA.

09-ghidra/
  Decompiled C output from the parallel Ghidra workers.
  Functions that crash Ghidra repeatedly are preserved as .asm instruction listings.

10-decompilation-diagnostics/
  Per-worker completion counts, failed-function lists, and Ghidra logs.
  Check overall-summary.txt and the fallback list; assembly fallback is not C decompilation.

12-search-index/
  functions.tsv: searchable function names, addresses, formats, and file paths.
  strings.tsv: unique filtered printable strings and occurrence counts.
  string-occurrences.tsv: each retained string with source file and line.
  references.tsv: direct calls between known Ghidra C function symbols, with source locations.
  binary-functions.tsv: functions independently decompiled from embedded frameworks, libraries, and extensions.
  binary-index-summary.txt: count of indexed embedded-binary function records.

04-headers/
  Objective-C headers, when supported by ipsw.

08-selectors.txt / 08-classnames.txt
  Objective-C selectors and class names, when available.

05-swift-metadata.txt
  Swift metadata reported by ipsw.

01-info.txt
  Parsed app Info.plist.

01-entitlements.xml
  Embedded XML entitlements, when present.

02-strings-all.txt / 03-strings-interesting.txt
  Extracted printable strings and likely URL/configuration references.
03-decoded-string-candidates.tsv
  Printable Base64, URL-safe Base64, hex, URL-percent, ROT13, reversed-text,
  and escaped-string candidates. These are not confirmed runtime-decrypted values.

06-storyboards.txt / 07-localization.txt
  UI and localization text extracted from the app bundle.

11-emulated/
  Optional angr analysis output. It may be empty if the binary or analysis
  environment is unsupported.

13-deobfuscation/
  mach-o-inventory.tsv: every detected Mach-O image, architecture, UUID,
  linked libraries, rpaths, sections, and encryption status where available.
  control-flow-recovery/: a separate conservative C view with literal-condition\n  branches folded; original Ghidra output remains untouched.\n  dispatcher-recovery/: a further separate view with only fully linear,\n  literal-state switch dispatchers reconstructed. Uncertain dispatchers remain.\n  deob-string-candidates.tsv: Base64, hex, and single-byte-XOR candidates
  recovered from selected constant/data sections, with binary, section,
  file offset, virtual address, method, and confidence. These are static
  candidates, not proof of runtime decryption or a complete deobfuscation.

Read 00-ARCHITECTURE.md first. Results are static-analysis output and may
contain incomplete or inaccurate decompilation.
TXT

cat >> "$O/00-ARCHITECTURE.md" <<'TXT'
14-binary-decompilation/<id>/
  functions/: raw Ghidra C output for one embedded native executable.
  control-flow-recovery/: separate conservative branch-recovered C output.
  dispatcher-recovery/: further separate dispatcher-recovered C output.
  recovery-summary.tsv: per-binary C file counts for both recovery stages.
  Original functions/ files are preserved; binaries without C output are skipped.

TXT

{
  echo ""
  echo "## Final bundle statistics"
  echo "- Decompilation status: $DECOMPILATION_STATUS"
  echo "- Functions requested: $REQUESTED_COUNT"
  echo "- Functions completed: $COMPLETED_COUNT"
  echo "- Assembly fallback functions: $FALLBACK_COUNT"
  echo "- Functions failed: $FAILED_COUNT"
  echo "- Functions missing: $MISSING_COUNT"
  echo "- Decompiled C files: $CFILES"
  echo "- Header files: $(find "$O/04-headers" -type f 2>/dev/null | wc -l)"
  echo "- Full app bundle size: $(du -sh "$O/15-Full-App-Bundle" | cut -f1)"
  echo "- Completed worker markers: $(find "$O/09-ghidra" -name '_slice-*.txt' | wc -l)"
} >> "$O/00-ARCHITECTURE.md"

cd "$W"
ZIP="$AN-FULL-DUMP-$(date -u +%Y%m%dT%H%M%SZ).zip"
zip -qr "$ZIP" out
[[ -s "$ZIP" ]] || { echo "ERROR: Final ZIP was not created" >&2; exit 1; }
echo "DONE: $W/$ZIP ($(du -h "$ZIP" | cut -f1))"
