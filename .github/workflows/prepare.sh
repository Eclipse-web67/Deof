#!/usr/bin/env bash
set -Eeuo pipefail

TAG="${1:?Usage: prepare.sh <release-tag> <ipa-filename> [workers]}"
NAME="${2:?Usage: prepare.sh <release-tag> <ipa-filename> [workers]}"
WORKERS="${3:-4}"
[[ "$WORKERS" =~ ^(1|2|4|8)$ ]] || { echo "ERROR: workers must be one of 1, 2, 4, or 8" >&2; exit 2; }
[[ "$NAME" == "$(basename -- "$NAME")" ]] || { echo "ERROR: IPA filename must not contain a path" >&2; exit 2; }

W="$PWD/wp"
O="$W/out"
F="$W/full"
C="$HOME/.cache/deof-tools"
T0=$(date +%s)
mkdir -p "$W"/{unpacked,headers,slices,sel,assets,frameworks,plist,entitlements} "$O" "$F" "$C"

command -v gh >/dev/null || { echo "ERROR: GitHub CLI (gh) is unavailable on this runner" >&2; exit 1; }
command -v curl >/dev/null || { echo "ERROR: curl is unavailable" >&2; exit 1; }

echo "Downloading $NAME from release $TAG..."
if ! gh release download "$TAG" --repo "$GITHUB_REPOSITORY" --pattern "$NAME" --dir "$W"; then
  echo "ERROR: Could not download '$NAME' from release '$TAG'." >&2
  echo "Available release assets:" >&2
  gh release view "$TAG" --repo "$GITHUB_REPOSITORY" --json assets --jq '.assets[].name' >&2 || true
  exit 1
fi
[[ -s "$W/$NAME" ]] || { echo "ERROR: Downloaded IPA is missing or empty: $W/$NAME" >&2; exit 1; }
mv "$W/$NAME" "$W/app.ipa"
unzip -tq "$W/app.ipa"
echo "IPA size: $(du -h "$W/app.ipa" | cut -f1)"

echo "Installing system dependencies..."
sudo apt-get update -qq
sudo apt-get install -y -qq unzip binutils python3-pip python3-venv openjdk-21-jre-headless zstd file ripgrep zip

install_ipsw() {
  if [[ ! -x "$C/ipsw" ]]; then
    echo "Installing ipsw..."
    gh release download --repo blacktop/ipsw --pattern 'ipsw_*_linux_x86_64.tar.gz' --dir "$C"
    local archive
    archive=$(find "$C" -maxdepth 1 -type f -name 'ipsw_*_linux_x86_64.tar.gz' -print -quit)
    [[ -n "$archive" ]] || { echo "ERROR: ipsw Linux archive was not downloaded" >&2; return 1; }
    tar -xzf "$archive" -C "$C" ipsw
  fi
  [[ -s "$C/ipsw" ]] || { echo "ERROR: ipsw executable was not extracted" >&2; return 1; }
  sudo install -m 0755 "$C/ipsw" /usr/local/bin/ipsw
}

install_ghidra() {
  if [[ ! -x "$HOME/.ghidra/support/analyzeHeadless" ]]; then
    echo "Installing Ghidra 12.2..."
    local archive="$C/ghidra_12.2_PUBLIC_20261016.zip"
    local url="https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.2_build/ghidra_12.2_PUBLIC_20261016.zip"
    local sha="2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67"
    curl -fL --retry 3 --retry-delay 2 "$url" -o "$archive"
    echo "$sha  $archive" | sha256sum --check -
    unzip -q "$archive" -d "$HOME"
    [[ -x "$HOME/ghidra_12.2_PUBLIC/support/analyzeHeadless" ]] || {
      echo "ERROR: Ghidra archive did not contain the expected folder" >&2; return 1;
    }
    rm -rf "$HOME/.ghidra"
    mv "$HOME/ghidra_12.2_PUBLIC" "$HOME/.ghidra"
  fi
}

install_python() {
  if [[ ! -x "$W/.venv/bin/python" ]]; then
    python3 -m venv "$W/.venv"
  fi
  if "$W/.venv/bin/python" -c 'import lief, capstone, angr, claripy' >/dev/null 2>&1; then
    echo "Reusing cached Python analysis environment."
    return
  fi
  "$W/.venv/bin/python" -m pip install --upgrade pip
  "$W/.venv/bin/python" -m pip install lief capstone angr claripy
}

pids=()
install_ipsw & pids+=("$!")
install_ghidra & pids+=("$!")
install_python & pids+=("$!")
failed=0
for pid in "${pids[@]}"; do
  if wait "$pid"; then
    :
  else
    echo "ERROR: Background dependency installation failed (PID $pid)" >&2
    failed=1
  fi
done
(( failed == 0 )) || exit 1
source "$W/.venv/bin/activate"

unzip -oq "$W/app.ipa" -d "$W/unpacked"
PAYLOAD="$W/unpacked/Payload"
[[ -d "$PAYLOAD" ]] || { echo "ERROR: IPA does not contain Payload/" >&2; exit 1; }
AD=$(find "$PAYLOAD" -maxdepth 1 -type d -name '*.app' -print -quit)
[[ -n "$AD" && -d "$AD" ]] || { echo "ERROR: No .app bundle found in Payload/" >&2; exit 1; }
[[ -s "$AD/Info.plist" ]] || { echo "ERROR: App bundle has no Info.plist" >&2; exit 1; }

AN=$(python3 - "$AD/Info.plist" <<'PY'
import plistlib, sys
with open(sys.argv[1], "rb") as f:
    data = plistlib.load(f)
name = data.get("CFBundleExecutable", "")
if not isinstance(name, str) or not name or "/" in name or "\n" in name:
    raise SystemExit("Invalid or missing CFBundleExecutable in Info.plist")
print(name)
PY
)
BIN="$AD/$AN"
[[ -f "$BIN" ]] || { echo "ERROR: CFBundleExecutable not found: $BIN" >&2; exit 1; }
file "$BIN" | grep -q 'Mach-O' || { echo "ERROR: App executable is not a Mach-O binary: $BIN" >&2; file "$BIN"; exit 1; }
echo "$AN" > "$W/an.txt"
echo "App: $AN | Binary size: $(du -h "$BIN" | cut -f1)"

# Inventory all Mach-O images in the bundle and recover conservative static string candidates.
python3 .github/workflows/deobfuscate-binaries.py "$AD" "$O/13-deobfuscation"

# Embedded framework and library decompilation runs in parallel with the main workers.

# Give users a plain-language map before they open the technical files.
cat > "$O/00-START-HERE.md" <<'GUIDE'
# Deof — Start here

Deof analyzes an iOS app bundle. Start with this file, then open the folders in order.

## What the parts mean

- **App executable**: the main Mach-O program launched for the app.
- **Framework**: a reusable library bundle used by the app.
- **.dylib**: a dynamic library loaded by the app or another library.
- **Extension**: a separate app component (for example, a share or notification extension), often with its own executable.
- **Mach-O**: Apple's native executable/library file format. One file may contain multiple CPU architectures.
- **Decompilation**: turning machine instructions into approximate C-like pseudocode. It is not the original source code.
- **Deobfuscation**: identifying and reversing transformations that hide code or data. A decoded string candidate is not proof that runtime behavior was recovered.

## Output map

| Folder/file | What it contains |
|---|---|
| 01–08 | App metadata, strings, headers, Swift/Objective-C metadata, resources |
| 09-ghidra | Function pseudocode and Ghidra references for the primary executable |
| 10-decompilation-diagnostics | Function coverage, failures and assembly fallbacks |
| 11-emulated | Optional angr experiments; check analysis-status.json |
| 03-decoded-string-candidates.tsv | Base64, URL-safe Base64, hex, URL-percent, ROT13, reversed-text and escaped-string candidates from extracted strings |\n| 12-search-index | Searchable function, string and reference tables, including embedded-binary function records |
| 13-deobfuscation/mach-o-inventory.tsv | Every detected Mach-O image in the app bundle, including frameworks and extensions |
| 13-deobfuscation/deob-string-candidates.tsv | Static Base64, hex and single-byte-XOR string candidates with file offsets and virtual addresses |
| 14-binary-decompilation/binary-manifest.tsv | Status and output location for each non-primary Mach-O binary |
| 14-binary-decompilation/<hash>/functions | C-like pseudocode or assembly fallback for each bundled binary |

## Important current limits

The primary app executable is decompiled in folder 09. Other detected Mach-O images are independently processed into folder 14. Check binary-manifest.tsv: encrypted images may be skipped and unsupported or malformed images may fail. Dynamic/runtime-only decryption is not claimed. Treat heuristic string candidates as leads that need verification.
GUIDE

# Preserve the app bundle, including resource forks, symlinks, and hidden entries.
cp -a "$AD/." "$F/"

# App metadata and linked frameworks.
ls -la "$AD/Frameworks" > "$O/01-frameworks.txt" 2>/dev/null || : 
if [[ -d "$AD/Frameworks" ]]; then cp -a "$AD/Frameworks" "$W/frameworks/"; fi
python3 - "$AD/Info.plist" "$O/01-info.txt" <<'PY'
import plistlib, pprint, sys
with open(sys.argv[1], "rb") as f:
    value = plistlib.load(f)
with open(sys.argv[2], "w") as f:
    pprint.pprint(value, stream=f, sort_dicts=True)
PY
cp "$AD/Info.plist" "$W/plist/"
find "$AD" -maxdepth 1 -type f \( -name '*.car' -o -name '*.png' -o -name '*.jpg' -o -name '*.ttf' -o -name '*.otf' -o -name '*.mp3' -o -name '*.mp4' -o -name '*.wav' -o -name '*.json' \) -exec cp --update=none {} "$W/assets/" \;

# Best-effort embedded entitlement extraction.
python3 - "$BIN" "$O/01-entitlements.xml" <<'PY'
import re, sys
raw = open(sys.argv[1], "rb").read()
matches = re.findall(rb"<\?xml.*?</plist>", raw, re.S)
if matches:
    with open(sys.argv[2], "wb") as f:
        f.write(matches[0])
else:
    with open(sys.argv[2], "w") as f:
        f.write("No embedded XML entitlements were found.\n")
PY

# Strings, storyboard/nib text, and localizations.
strings -a -n 6 "$BIN" | sort -u > "$O/02-strings-all.txt"
python3 .github/workflows/decode-strings.py "$O/02-strings-all.txt" "$O/03-decoded-string-candidates.tsv"
rg -a -i 'https?://|api\.|/v[0-9]+/|token|key|secret|decrypt' "$O/02-strings-all.txt" | sort -u > "$O/03-strings-interesting.txt" || :
find "$AD" \( -name '*.nib' -o -name '*.storyboardc' \) -print0 |
while IFS= read -r -d '' item; do
  echo "=== $item ==="
  if [[ -d "$item" ]]; then
    find "$item" -type f -print0 | xargs -0 -r strings -a
  else
    strings -a "$item"
  fi
done > "$O/06-storyboards.txt" 2>/dev/null || :
python3 - "$AD" "$O/07-localization.txt" <<'PY'
import os, plistlib, subprocess, sys
root, output = sys.argv[1:]
with open(output, "w", encoding="utf-8") as out:
    for base, _, files in os.walk(root):
        for name in files:
            if not name.endswith(".strings"):
                continue
            path = os.path.join(base, name)
            out.write(f"\n=== {path} ===\n")
            try:
                with open(path, "rb") as f:
                    value = plistlib.load(f)
                out.write(repr(value) + "\n")
            except Exception:
                try:
                    text = subprocess.run(["strings", "-a", path], check=False, capture_output=True, text=True).stdout
                    out.write(text)
                except Exception as exc:
                    out.write(f"[could not decode: {exc}]\n")
PY

# Optional IPSW metadata extraction; failures are recorded rather than hidden.
mkdir -p "$W/headers" "$O/04-headers"
if ipsw class-dump "$BIN" --headers --output "$W/headers" > "$W/class-dump.log" 2>&1; then
  cp -a "$W/headers/." "$O/04-headers/" 2>/dev/null || :
else
  echo "ipsw class-dump failed; see class-dump.log in the run logs." > "$O/04-headers/README.txt"
  cat "$W/class-dump.log" >&2
fi
if ! ipsw swift-dump "$BIN" --demangle > "$O/05-swift-metadata.txt" 2>"$W/swift-info.log"; then
  echo "ipsw swift-info failed; see run logs." > "$O/05-swift-metadata.txt"
  cat "$W/swift-info.log" >&2
fi

# Extract Objective-C selectors and class names when LIEF supports the binary layout.
python3 - "$BIN" "$W/sel" "$O" <<'PY'
import os, sys
binary, output, report = sys.argv[1:]
os.makedirs(output, exist_ok=True)
selectors, classes = set(), set()
try:
    import lief
    parsed = lief.parse(binary)
    candidates = list(parsed) if parsed is not None and not hasattr(parsed, "sections") else [parsed]
    for item in candidates:
        for section in getattr(item, "sections", []):
            name = getattr(section, "name", "")
            if name not in ("__objc_methname", "__objc_classname"):
                continue
            raw = bytes(section.content)
            for chunk in raw.split(b"\0"):
                if not chunk:
                    continue
                try:
                    value = chunk.decode("utf-8")
                except UnicodeDecodeError:
                    continue
                if value.isprintable() and len(value) < 200:
                    (selectors if name == "__objc_methname" else classes).add(value)
except Exception as exc:
    with open(os.path.join(report, "08-lief-warning.txt"), "w") as f:
        f.write(f"LIEF metadata extraction unavailable: {exc}\n")
for filename, values in (("s.txt", selectors), ("c.txt", classes)):
    with open(os.path.join(output, filename), "w") as f:
        f.write("\n".join(sorted(values)))
        if values:
            f.write("\n")
for filename, values in (("08-selectors.txt", selectors), ("08-classnames.txt", classes)):
    with open(os.path.join(report, filename), "w") as f:
        f.write("\n".join(sorted(values)))
        if values:
            f.write("\n")
PY

# Ghidra import and function enumeration. Do not mask headless failures.
cat > "$W/Deof.java" <<'JAVA'
import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import java.io.*;
import java.nio.file.*;
public class Deof extends GhidraScript {
 public void run() throws Exception {
  String mode = System.getenv("DEO_MODE");
  if ("export".equals(mode)) {
   try (PrintWriter pw = new PrintWriter(System.getenv("DEO_FUNCS"))) {
    for (Function f : currentProgram.getFunctionManager().getFunctions(true))
     pw.println(f.getEntryPoint() + "\t" + f.getName());
   }
  }
 }
}
JAVA

# Ghidra requires the project parent directory to exist before creating a project.
mkdir -p "$W/gp"
DEO_MODE=export DEO_FUNCS="$W/fn.txt" "$HOME/.ghidra/support/analyzeHeadless" "$W/gp" "$AN" \
  -import "$BIN" -max-cpu 4 -analysisTimeoutPerFile 600 -scriptPath "$W" -postScript Deof.java \
  > "$W/gh.log" 2>&1 || { tail -80 "$W/gh.log" >&2; exit 1; }
[[ -s "$W/fn.txt" ]] || { echo "ERROR: Ghidra exported no functions" >&2; tail -80 "$W/gh.log" >&2; exit 1; }
TOTAL=$(wc -l < "$W/fn.txt")
split -n "l/$WORKERS" -d "$W/fn.txt" "$W/slices/s-"
for ((i=0; i<WORKERS; i++)); do
  printf -v part "%s/s-%02d" "$W/slices" "$i"
  [[ -f "$part" ]] || : > "$part"
done
echo "Sliced $TOTAL functions across $WORKERS workers."

# Optional angr analysis runs separately. Preserve diagnostics in the output artifact.
(
  mkdir -p "$O/11-emulated"
  if python3 - "$BIN" "$O/11-emulated" > "$W/angr.log" 2>&1 <<'PY'
import json, os, re, sys, traceback
import angr

binary, output = sys.argv[1:]
os.makedirs(output, exist_ok=True)
project = angr.Project(binary, auto_load_libs=False)
cfg = project.analyses.CFGFast(normalize=True, resolve_indirect_jumps=False)
pattern = re.compile(r"(decrypt|decode|xor|unmask)", re.I)
functions = [f for f in cfg.kb.functions.values() if pattern.search(f.name or "")][:100]
results, errors = [], []
arch = project.arch.name.upper()
return_register = {
    "AARCH64": "x0",
    "ARMEL": "r0",
    "ARMHF": "r0",
    "AMD64": "rax",
    "X86": "eax",
}.get(arch)
if functions and return_register is None:
    raise RuntimeError(f"Unsupported angr architecture for return-value extraction: {project.arch.name}")
for function in functions:
    try:
        # Avoid passing Claripy ASTs as untyped FFI arguments.
        state = project.factory.call_state(function.addr)
        manager = project.factory.simgr(state)
        manager.run(n=50)
        for item in manager.deadended + manager.active:
            try:
                stage = "read_return_pointer"
                pointer = item.solver.eval(getattr(item.regs, return_register))
                if pointer > 0:
                    stage = "load_return_memory"
                    memory_value = item.memory.load(pointer, 256)
                    stage = "concretize_return_memory"
                    # Avoid Claripy's cast_to=bytes FFI conversion path. Solver.eval()
                    # returns a Python integer, which can be converted deterministically.
                    concrete_value = item.solver.eval(memory_value)
                    byteorder = "little" if project.arch.memory_endness == "Iend_LE" else "big"
                    raw_value = int(concrete_value).to_bytes(256, byteorder=byteorder)
                    value = raw_value.split(b"\0", 1)[0]
                    if value and len(value) > 3:
                        results.append({"function": function.name, "address": hex(function.addr),
                                        "value": value.decode("utf-8", "replace")})
            except Exception as exc:
                errors.append({"function": function.name, "address": hex(function.addr),
                               "stage": locals().get("stage", "unknown"),
                               "error": f"{type(exc).__name__}: {exc}"})
    except Exception as exc:
        errors.append({"function": function.name, "address": hex(function.addr),
                       "stage": "call_state_or_simulation",
                       "error": f"{type(exc).__name__}: {exc}"})
with open(os.path.join(output, "recovered.json"), "w", encoding="utf-8") as f:
    json.dump(results, f, indent=2)
status = ("no_matching_functions" if not functions else
          "recovered" if results else
          "inconclusive" if not errors else "partial_failure")
with open(os.path.join(output, "analysis-status.json"), "w", encoding="utf-8") as f:
    json.dump({"status": status, "architecture": project.arch.name,
               "functions_examined": len(functions), "recovered_values": len(results),
               "individual_errors": len(errors), "recovery_success": bool(results),
               "limitations": ["No values were recovered; a completed simulation is not proof of successful deobfuscation."] if not results else [],
               "errors": errors[:100]}, f, indent=2)
print(f"angr status={status}: {len(functions)} functions examined, {len(results)} values recovered, {len(errors)} per-state errors")
PY
  then
    cp "$W/angr.log" "$O/11-emulated/angr.log"
  else
    cp "$W/angr.log" "$O/11-emulated/angr.log"
    echo "angr analysis failed; see angr.log in this directory." > "$O/11-emulated/README.txt"
    printf '[]\n' > "$O/11-emulated/recovered.json"
    printf '{"status":"failed","log":"angr.log"}\n' > "$O/11-emulated/analysis-status.json"
    echo "WARNING: optional angr analysis failed; diagnostics are included in the archive." >&2
  fi
) &
ANGR_PID=$!

cat > "$O/00-ARCHITECTURE.md" <<MD
# $AN — $(date -u +%Y-%m-%dT%H:%M:%SZ)

## Analysis summary
- Total Ghidra functions: $TOTAL
- Decompilation workers: $WORKERS
- Binary size: $(du -h "$BIN" | cut -f1)
- IPA size: $(du -h "$W/app.ipa" | cut -f1)
- Ghidra: 12.2
MD

if ! wait "$ANGR_PID"; then
  echo "WARNING: optional angr analysis process failed." >&2
fi
echo "Prepare complete in $(( $(date +%s) - T0 )) seconds."
