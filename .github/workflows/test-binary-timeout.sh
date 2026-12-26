#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(mktemp -d)"
trap 'rm -rf "$ROOT"' EXIT
APP="$ROOT/app"
OUT="$ROOT/out/14-binary-decompilation"
PROJECTS="$ROOT/projects"
FAKE_HOME="$ROOT/home"
BINARY_PATH="Frameworks/Slow.framework/Slow"
mkdir -p "$APP/Frameworks/Slow.framework" "$ROOT/out/13-deobfuscation" "$FAKE_HOME/.ghidra/support"
printf 'fixture' > "$APP/$BINARY_PATH"
cat > "$ROOT/out/13-deobfuscation/mach-o-inventory.tsv" <<'EOF'
path	architecture	encrypted
Frameworks/Slow.framework/Slow	ARM64	false
EOF

cat > "$FAKE_HOME/.ghidra/support/analyzeHeadless" <<'FAKE'
#!/usr/bin/env bash
set -Eeuo pipefail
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
  "$APP" "Primary" "$OUT" "$PROJECTS" "$BINARY_PATH"

ROW="$(find "$OUT" -name manifest-row.tsv -print -quit)"
[[ -n "$ROW" ]]
echo "Captured manifest row:"
cat "$ROW"
python3 - "$ROW" "$OUT" <<'PY'
import csv, pathlib, sys
with open(sys.argv[1], newline="", encoding="utf-8") as stream:
    values = next(csv.reader(stream, delimiter="\t"))
row = dict(zip(("path", "status", "architecture", "c_functions", "asm_fallback", "output"), values))
assert row["status"] == "TIMEOUT_PARTIAL", row
assert row["c_functions"] == "2", row
assert row["asm_fallback"] == "0", row
root = pathlib.Path(sys.argv[2])
assert len(list(root.glob("*/functions/*.c"))) == 2
manifests = list(root.glob("binary-manifest-*.tsv"))
assert len(manifests) == 1, manifests
with manifests[0].open(newline="", encoding="utf-8") as stream:
    merged = list(csv.DictReader(stream, delimiter="\\t"))
assert len(merged) == 1 and merged[0]["status"] == "TIMEOUT_PARTIAL", merged
PY

echo "PASS: timed-out embedded analysis preserves and reports partial C output."
