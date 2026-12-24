#!/usr/bin/env bash
set -Eeuo pipefail

SLICE="${1:?Usage: slice.sh <slice-number> <app-name>}"
AN="${2:?Usage: slice.sh <slice-number> <app-name>}"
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
  int found = 0, completed = 0, failed = 0, missing = 0;
  try (PrintWriter failures = new PrintWriter(new File(output, "_failed-functions.tsv"))) {
   for (String line : Files.readAllLines(Paths.get(System.getenv("DEO_SLICE")))) {
    String[] fields = line.split("\t", 2);
    String address = fields.length > 0 ? fields[0] : "unknown";
    String name = fields.length > 1 ? fields[1] : "unknown";
    try {
     Function function = manager.getFunctionAt(toAddr(address));
     if (function == null) {
      missing++;
      failures.println(address + "\t" + name + "\tNOT_FOUND");
      continue;
     }
     found++;
     DecompileResults result;
     try {
      result = decompiler.decompileFunction(function, 60, monitor);
     } catch (Exception firstFailure) {
      String firstMessage = String.valueOf(firstFailure.getMessage()).toLowerCase();
      if (!firstMessage.contains("process died")) throw firstFailure;
      // Ghidra may throw when its decompiler process dies instead of returning
      // an incomplete result. Reopen the interface and retry that function once.
      decompiler.dispose();
      decompiler = new DecompInterface();
      if (!decompiler.openProgram(currentProgram))
       throw new IOException("Could not restart Ghidra decompiler after process failure", firstFailure);
      result = decompiler.decompileFunction(function, 60, monitor);
     }
     if (result != null && !result.decompileCompleted() && result.getErrorMessage() != null
         && result.getErrorMessage().toLowerCase().contains("process died")) {
      decompiler.dispose();
      decompiler = new DecompInterface();
      if (!decompiler.openProgram(currentProgram))
       throw new IOException("Could not restart Ghidra decompiler after process failure");
      result = decompiler.decompileFunction(function, 60, monitor);
     }
     if (result != null && result.decompileCompleted() && result.getDecompiledFunction() != null) {
      // Address-based names are unique and avoid filesystem filename-length limits.
      File destination = new File(output, "function_" + function.getEntryPoint() + ".c");
      try (PrintWriter writer = new PrintWriter(destination)) {
       writer.println("// " + function.getName() + " @" + function.getEntryPoint());
       writer.println(result.getDecompiledFunction().getC());
      }
      completed++;
     } else {
      failed++;
      String message = result == null ? "NO_RESULT" : result.getErrorMessage();
      failures.println(address + "\t" + name + "\t" + (message == null ? "INCOMPLETE" : message.replaceAll("[\\r\\n\\t]+", " ")));
     }
    } catch (Exception exception) {
     failed++;
     failures.println(address + "\t" + name + "\t" + exception.getClass().getSimpleName() + ": " + String.valueOf(exception.getMessage()).replaceAll("[\\r\\n\\t]+", " "));
    }
   }
  }
  decompiler.dispose();
  try (PrintWriter summary = new PrintWriter(new File(output, "_slice-summary.txt"))) {
   summary.println("requested=" + Files.readAllLines(Paths.get(System.getenv("DEO_SLICE"))).size());
   summary.println("found=" + found);
   summary.println("completed=" + completed);
   summary.println("failed=" + failed);
   summary.println("missing=" + missing);
  }
  println("DONE: completed=" + completed + " found=" + found + " failed=" + failed + " missing=" + missing);
 }
}
JAVA

DEO_OUT="$W/out" DEO_SLICE="$SF" "$HOME/.ghidra/support/analyzeHeadless" "$PROJECT" "$AN" \
  -process -noanalysis -scriptPath "$W" -postScript Deof.java > "$W/decompile.log" 2>&1 \
  || { tail -80 "$W/decompile.log" >&2; exit 1; }
echo "Slice $SLICE produced $(find "$W/out" -type f -name '*.c' | wc -l) C source files."
[[ -s "$W/out/_slice-summary.txt" ]] || { echo "ERROR: Ghidra did not produce a slice summary" >&2; exit 1; }
echo "slice $SLICE completed" > "$W/out/_slice-$SLICE.txt"
mv "$W/out/_slice-summary.txt" "$W/out/_slice-$SLICE-summary.txt"
mv "$W/out/_failed-functions.tsv" "$W/out/_slice-$SLICE-failed-functions.tsv"
cp "$W/decompile.log" "$W/out/_slice-$SLICE-decompile.log"
