#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(mktemp -d)"
trap 'rm -rf "$ROOT"' EXIT
APP="$ROOT/app"
FAKE_HOME="$ROOT/home"
PARTIAL_PATH="Frameworks/Slow.framework/Slow"
ANALYSIS_PATH="Frameworks/NoScript.framework/NoScript"
mkdir -p "$APP/Frameworks/Slow.framework" "$APP/Frameworks/NoScript.framework" "$FAKE_HOME/.ghidra/support"
printf 'fixture' > "$APP/$PARTIAL_PATH"
printf 'fixture' > "$APP/$ANALYSIS_PATH"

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

run_case() {
  local label="$1" binary_path="$2" out="$ROOT/$1/out/14-binary-decompilation"
  mkdir -p "$(dirname "$out")/13-deobfuscation"
  printf 'path\tarchitecture\tencrypted\n%s\tARM64\tfalse\n' "$binary_path" \
    > "$(dirname "$out")/13-deobfuscation/mach-o-inventory.tsv"
  HOME="$FAKE_HOME" DEO_BINARY_TIMEOUT=1s bash .github/workflows/decompile-bundle-binaries.sh \
    "$APP" "Primary" "$out" "$ROOT/$label/projects" "$binary_path"
}

run_case partial "$PARTIAL_PATH"
run_case analysis "$ANALYSIS_PATH"

python3 - "$ROOT" <<'PY'
import csv, pathlib, sys
root = pathlib.Path(sys.argv[1])

def read_case(label):
    out = root / label / "out" / "14-binary-decompilation"
    row_file = next(out.glob("*/manifest-row.tsv"))
    with row_file.open(newline="", encoding="utf-8") as stream:
        values = next(csv.reader(stream, delimiter="\t"))
    row = dict(zip(("path", "status", "architecture", "c_functions", "asm_fallback", "output"), values))
    manifests = list(out.glob("binary-manifest-*.tsv"))
    assert len(manifests) == 1, manifests
    with manifests[0].open(newline="", encoding="utf-8") as stream:
        merged = list(csv.DictReader(stream, delimiter="\t"))
    assert len(merged) == 1 and merged[0]["status"] == row["status"], merged
    return out, row

partial_out, partial = read_case("partial")
analysis_out, analysis = read_case("analysis")
assert partial["status"] == "TIMEOUT_PARTIAL", partial
assert partial["c_functions"] == "2" and partial["asm_fallback"] == "0", partial
assert len(list(partial_out.glob("*/functions/*.c"))) == 2
assert (partial_out / partial["output"] / "decompiler-script-started.txt").is_file()
assert analysis["status"] == "TIMEOUT_BEFORE_DECOMPILER_SCRIPT", analysis
assert analysis["c_functions"] == "0" and analysis["asm_fallback"] == "0", analysis
assert not (analysis_out / analysis["output"] / "decompiler-script-started.txt").exists()
PY

echo "PASS: partial decompilation and pre-script analysis timeouts are distinguished."
