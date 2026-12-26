import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;

public class DeofBinary extends GhidraScript {
  private String clean(String s) { return s.replaceAll("[^A-Za-z0-9_.-]", "_"); }

  private void writeProgress(Path base, int processed, int total, int ok, int fallback) throws IOException {
    Path target = base.resolve("progress.tsv");
    Path temp = base.resolve("progress.tsv.tmp");
    String value = "processed\ttotal\tc_decompiled\tassembly_fallback\n"
      + processed + "\t" + total + "\t" + ok + "\t" + fallback + "\n";
    Files.write(temp, value.getBytes(StandardCharsets.UTF_8));
    try {
      Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
    } catch (AtomicMoveNotSupportedException ex) {
      Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING);
    }
  }

  public void run() throws Exception {
    String root = System.getenv("DEO_BINARY_OUT");
    if (root == null || root.isEmpty()) throw new IllegalStateException("DEO_BINARY_OUT is missing");
    Path base = Paths.get(root);
    Path funcs = base.resolve("functions");
    Files.createDirectories(funcs);
    // This marker is written only after Ghidra finishes auto-analysis and starts the post-script.
    Files.write(base.resolve("decompiler-script-started.txt"), "started\n".getBytes(StandardCharsets.UTF_8));
    DecompInterface decomp = new DecompInterface();
    decomp.openProgram(currentProgram);
    int ok = 0, failed = 0, total = 0, processed = 0;
    writeProgress(base, processed, 0, ok, failed);
    try (PrintWriter index = new PrintWriter(Files.newBufferedWriter(base.resolve("functions.tsv"), StandardCharsets.UTF_8));
         PrintWriter errors = new PrintWriter(Files.newBufferedWriter(base.resolve("failures.tsv"), StandardCharsets.UTF_8))) {
      index.println("address\tname\tfile\tstatus");
      errors.println("address\tname\treason");
      FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
      while (it.hasNext() && !monitor.isCancelled()) {
        Function f = it.next();
        if (f.isExternal()) continue;
        total++;
        String addr = f.getEntryPoint().toString();
        // Address is unique per function and keeps paths below filesystem limits.
        String stem = clean(addr);
        DecompileResults result = decomp.decompileFunction(f, 90, monitor);
        if (result.decompileCompleted() && result.getDecompiledFunction() != null) {
          Path out = funcs.resolve(stem + ".c");
          Files.write(out, result.getDecompiledFunction().getC().getBytes(StandardCharsets.UTF_8));
          index.println(addr + "\t" + f.getName().replace("\t", " ") + "\tfunctions/" + stem + ".c\tC");
          ok++;
        } else {
          String reason = result.getErrorMessage() == null ? "decompilation failed" : result.getErrorMessage().replace("\t", " ").replace("\n", " ");
          Path out = funcs.resolve(stem + ".asm");
          try (PrintWriter asm = new PrintWriter(Files.newBufferedWriter(out, StandardCharsets.UTF_8))) {
            Listing listing = currentProgram.getListing();
            InstructionIterator ins = listing.getInstructions(f.getBody(), true);
            while (ins.hasNext()) {
              Instruction instruction = ins.next();
              asm.println(instruction.getAddress() + ": " + instruction);
            }
          }
          index.println(addr + "\t" + f.getName().replace("\t", " ") + "\tfunctions/" + stem + ".asm\tASM_FALLBACK");
          errors.println(addr + "\t" + f.getName().replace("\t", " ") + "\t" + reason);
          failed++;
        }
        processed++;
        // Flush each row so a hard timeout cannot discard the completed index.
        index.flush();
        errors.flush();
        if (processed % 25 == 0) writeProgress(base, processed, total, ok, failed);
      }
    } finally {
      decomp.dispose();
    }
    writeProgress(base, processed, total, ok, failed);
    try (PrintWriter summary = new PrintWriter(Files.newBufferedWriter(base.resolve("summary.tsv"), StandardCharsets.UTF_8))) {
      summary.println("binary\tarchitecture\ttotal\tc_decompiled\tassembly_fallback\tstatus");
      summary.println(currentProgram.getName().replace("\t", " ") + "\t" + currentProgram.getLanguage().getLanguageID().getIdAsString() + "\t" + total + "\t" + ok + "\t" + failed + "\t" + (monitor.isCancelled() ? "CANCELLED" : "COMPLETE"));
    }
  }
}