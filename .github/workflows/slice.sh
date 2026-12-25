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
import java.util.HexFormat;
import java.util.List;
import ghidra.program.model.symbol.Reference;
public class Deof extends GhidraScript {
 public void run() throws Exception {
  String output = System.getenv("DEO_OUT");
  new File(output).mkdirs();
  DecompInterface decompiler = new DecompInterface();
  if (!decompiler.openProgram(currentProgram))
   throw new IOException("Could not open current Ghidra program");
  FunctionManager manager = currentProgram.getFunctionManager();
  int found = 0, completed = 0, fallback = 0, failed = 0, missing = 0;
  List<String> sliceLines = Files.readAllLines(Paths.get(System.getenv("DEO_SLICE")));
  try (PrintWriter failures = new PrintWriter(new File(output, "_failed-functions.tsv"));
       PrintWriter fallbacks = new PrintWriter(new File(output, "_fallback-functions.tsv"));
       PrintWriter references = new PrintWriter(new File(output, "_ghidra-call-references.tsv"))) {
   for (String line : sliceLines) {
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
     InstructionIterator refInstructions = currentProgram.getListing().getInstructions(function.getBody(), true);
     while (refInstructions.hasNext()) {
      Instruction refInstruction = refInstructions.next();
      for (Reference reference : currentProgram.getReferenceManager().getReferencesFrom(refInstruction.getAddress())) {
       if (!reference.getReferenceType().isCall()) continue;
       Function target = manager.getFunctionAt(reference.getToAddress());
       if (target == null) target = manager.getFunctionContaining(reference.getToAddress());
       if (target != null && !target.getEntryPoint().equals(function.getEntryPoint()))
        references.println(function.getEntryPoint() + "\t" + function.getName() + "\t"
            + target.getEntryPoint() + "\t" + target.getName() + "\t"
            + refInstruction.getAddress() + "\t" + reference.getReferenceType());
      }
     }
     DecompileResults result = null;
     Exception lastProcessFailure = null;
     // A single restart was not enough for an intermittent native decompiler
     // crash. Retry a bounded number of times with a fresh process each time.
     for (int attempt = 1; attempt <= 3; attempt++) {
      try {
       result = decompiler.decompileFunction(function, 60 * attempt, monitor);
       String error = result == null ? "" : String.valueOf(result.getErrorMessage());
       if (result != null && result.decompileCompleted()
           && result.getDecompiledFunction() != null) {
        lastProcessFailure = null;
        break;
       }
       if (!error.toLowerCase().contains("process died")) break;
       lastProcessFailure = new IOException(error);
      } catch (Exception attemptFailure) {
       String message = String.valueOf(attemptFailure.getMessage()).toLowerCase();
       if (!message.contains("process died")) throw attemptFailure;
       lastProcessFailure = attemptFailure;
      }
      if (attempt < 3) {
       println("WARN: decompiler process died for " + function.getEntryPoint()
           + "; restarting for retry " + (attempt + 1) + "/3");
       decompiler.dispose();
       decompiler = new DecompInterface();
       if (!decompiler.openProgram(currentProgram))
        throw new IOException("Could not restart Ghidra decompiler after process failure",
            lastProcessFailure);
      }
     }
     if (lastProcessFailure != null) {
      // Preserve the function's instruction listing if the native decompiler
      // repeatedly crashes, rather than silently losing the function.
      File destination = new File(output, "function_" + function.getEntryPoint() + ".asm");
      int instructionCount = 0;
      try (PrintWriter writer = new PrintWriter(destination)) {
       writer.println("; " + function.getName() + " @" + function.getEntryPoint());
       writer.println("; C decompilation unavailable: native decompiler process died after 3 attempts.");
       InstructionIterator instructions = currentProgram.getListing().getInstructions(function.getBody(), true);
       while (instructions.hasNext()) {
        Instruction instruction = instructions.next();
        writer.printf("%s  %s  %s%n", instruction.getAddress(),
            HexFormat.of().formatHex(instruction.getBytes()), instruction.toString());
        instructionCount++;
       }
      }
      if (instructionCount == 0)
       throw new IOException("Decompiler crashed and no instructions were available for fallback export",
           lastProcessFailure);
      fallback++;
      fallbacks.println(address + "\t" + name + "\tDECOMPILER_PROCESS_DIED; exported "
          + instructionCount + " instructions to " + destination.getName());
      println("WARN: exported assembly fallback for " + function.getEntryPoint()
          + " (" + instructionCount + " instructions)");
      continue;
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
   summary.println("requested=" + sliceLines.size());
   summary.println("found=" + found);
   summary.println("completed=" + completed);
   summary.println("fallback=" + fallback);
   summary.println("failed=" + failed);
   summary.println("missing=" + missing);
  }
  println("DONE: completed=" + completed + " fallback=" + fallback + " found=" + found + " failed=" + failed + " missing=" + missing);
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
mv "$W/out/_fallback-functions.tsv" "$W/out/_slice-$SLICE-fallback-functions.tsv"
mv "$W/out/_ghidra-call-references.tsv" "$W/out/_slice-$SLICE-ghidra-call-references.tsv"
cp "$W/decompile.log" "$W/out/_slice-$SLICE-decompile.log"
