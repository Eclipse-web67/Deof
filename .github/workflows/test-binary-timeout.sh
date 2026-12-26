#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(mktemp -d)"
trap 'rm -rf "$ROOT"' EXIT
APP="$ROOT/app"
OUT="$ROOT/out/14-binary-decompilation"
PROJECTS="$ROOT/projects"
FAKE_HOME="$ROOT/home"
PARTIAL_PATH="Frameworks/Slow.framework/Slow"
ANALYSIS_PATH="Frameworks/NoScript.framework/NoScript"
mkdir -p "$APP/Frameworks/Slow.framework" "$APP/Frameworks/NoScript.framework" \
  "$ROOT/out/13-deobfuscation" "$FAKE_HOME/.ghidra/support"
printf 'fixture' > "$APP/$PARTIAL_PATH"
printf 'fixture' > "$APP/$ANALYSIS_PATH"
cat > "$ROOT/out/13-deobfuscation/mach-o-inventory.tsv" <<'EOF'
path	architecture	encrypted
Frameworks/Slow.framework/Slow	ARM64	false
Frameworks/NoScript.framework/NoScript	ARM64	false
EOF

cat > "$FAKE_HOME/.ghidra/support/analyzeHeadless" <<'FAKE'
#!/usr/bin/env bash
set -Eeuo pipefail
if [[ "$4" == *"NoScript"* ]]; then
  # Simulate Ghidra timing out before its post-analysis script can run.
  sleep 10
fi
printf 'started\n' > "$DEO_BINARY_OUT/decompiler-script-started.txt"
mkdir -p "$DEO_BINARY_OUT/functions"
printf 'address\tname\tfile\tstatus\n' > "$DEO_BINARY_OUT/functions.tsv"
printf '1000\tfirst\tfunctions/1000.c\tC\n' >> "$DEO_BINARY_OUT/functions.tsv"
printf '2000\tsecond\tfunctions/2000.c\tC\n' >> "$DEO_BINARY_OUT/functions.tsv"
printf 'void first(void) {}\n' > "$DEO_BINARY_OUT/functions/1000.c"
printf 'void second(void) {}\n' > "$DEO_BINARY_OUT/functions/2000.c"
sleep 10
FAKE
chmod +x "$FAKE_HOME/.ghidra/support/analyzeHeadless"

HOME="$FAKE_HOME" DEO_BINARY_TIMEOUT=1s bash .github/workflows/decompile-bundle-binaries.sh \
  "$APP" "Primary" "$OUT" "$PROJECTS"

python3 - "$OUT" <<'PY'
import csv, pathlib, sys
root = pathlib.Path(sys.argv[1])
manifest = root / "binary-manifest.tsv"
with manifest.open(newline="", encoding="utf-8") as stream:
    rows = list(csv.DictReader(stream, delimiter="\t"))
assert len(rows) == 2, rows
by_path = {row["path"]: row for row in rows}
partial = by_path["Frameworks/Slow.framework/Slow"]
analysis = by_path["Frameworks/NoScript.framework/NoScript"]
assert partial["status"] == "TIMEOUT_PARTIAL", partial
assert partial["c_functions"] == "2" and partial["asm_fallback"] == "0", partial
assert analysis["status"] == "TIMEOUT_BEFORE_DECOMPILER_SCRIPT", analysis
assert analysis["c_functions"] == "0" and analysis["asm_fallback"] == "0", analysis
assert len(list(root.glob("*/functions/*.c"))) == 2
partial_dir = root / partial["output"]
assert (partial_dir / "decompiler-script-started.txt").is_file()
analysis_dir = root / analysis["output"]
assert not (analysis_dir / "decompiler-script-started.txt").exists()
summary = (root / "summary.txt").read_text()
assert "TIMEOUT_PARTIAL: 1" in summary, summary
assert "TIMEOUT_BEFORE_DECOMPILER_SCRIPT: 1" in summary, summary
PY

echo "PASS: partial decompilation and pre-script analysis timeouts are distinguished."
