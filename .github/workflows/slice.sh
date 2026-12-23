#!/usr/bin/env bash
set -Eeuo pipefail

SLICE="\${1:?Usage: slice.sh <slice-number> <app-name>}"
AN="\${2:?Usage: slice.sh <slice-number> <app-name>}"
W="$PWD/wo"
PROJECT="$PWD/gp"
SF="$PWD/slices/s-$(printf '%02d' "$SLICE")"

[[ -x "$HOME/.ghidra/support/analyzeHeadless" ]] || { echo "ERROR: Ghidra analyzeHeadless is missing from cache" >&2; exit 1; }
[[ -d "$PROJECT" ]] || { echo "ERROR: Ghidra project directory is missing: $PROJECT" >&2; exit 1; }
[[ -f "$SF" ]] || { echo "ERROR: Missing function slice: $SF" >&2; exit 1; }
mkdir -p "$W/out"
echo "Slice $SLICE: $(wc -l < "$SF") functions"

cat > "$W/Deof.java" <<'JAVA'
import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import java.io.*;
import java.nio.file.*;
public class Deof extends GhidraScript {
 public void run() throws Exception {
  String output = System.getenv("DEO_OUT");
  new File(output).mkdirs();
  DecompInterface decompiler = new DecompInterface();
  if (!decompiler.openProgram(currentProgram))
   throw new IOException("Could not open current Ghidra program");
  FunctionManager manager = currentProgram.getFunctionManager();
  int found = 0, completed = 0;
  for (String line : Files.readAllLines(Paths.get(System.getenv("DEO_SLICE")))) {
   try {
    String[] fields = line.split("\\t", 2);
    Function function = manager.getFunctionAt(toAddr(fields[0]));
    if (function == null) continue;
    found++;
    DecompileResults result = decompiler.decompileFunction(function, 60, monitor);
    if (result != null && result.decompileCompleted()) {
     String safeName = function.getName().replaceAll("[^A-Za-z0-9_.-]", "_");
     File destination = new File(output, safeName + "_" + function.getEntryPoint() + ".c");
     try (PrintWriter writer = new PrintWriter(destination)) {
      writer.println("// " + function.getName() + " @" + function.getEntryPoint());
      writer.println(result.getDecompiledFunction().getC());
     }
     completed++;
    }
   } catch (Exception exception) {
    println("Skipped function: " + exception.getMessage());
   }
  }
  decompiler.dispose();
  println("DONE:" + completed + "/" + found);
 }
}
JAVA

DEO_OUT="$W/out" DEO_SLICE="$SF" "$HOME/.ghidra/support/analyzeHeadless" "$PROJECT" "$AN" \
  -process -noanalysis -scriptPath "$W" -postScript Deof.java > "$W/decompile.log" 2>&1 \
  || { tail -80 "$W/decompile.log" >&2; exit 1; }
echo "Slice $SLICE produced $(find "$W/out" -type f -name '*.c' | wc -l) C source files."
echo "slice $SLICE completed" > "$W/out/_slice-$SLICE.txt"
