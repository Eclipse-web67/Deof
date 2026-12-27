#!/usr/bin/env python3
"""Known-answer tests for conservative switch-dispatcher recovery."""
import importlib.util
import tempfile
import subprocess
import sys
import shutil
from pathlib import Path

path = Path(".github/workflows/recover-dispatcher.py")
spec = importlib.util.spec_from_file_location("recover_dispatcher", path)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

flat = """int f(void) {
  int state = 0;
  while (1) {
    switch (state) {
      case 0: first(); state = 2; break;
      case 1: return 99; break;
      case 2: second(); state = 1; break;
    }
  }
}
"""
out, count = module.recover(flat)
assert count == 1, (count, out)
assert out.index("first();") < out.index("second();")
assert "while (1)" not in out and "switch (state)" not in out
assert "state = 2;" not in out

# Nonlinear paths, loops, unknown transitions, and incomplete case graphs stay intact.
unsafe = [
    flat.replace("state = 2", "state = runtime_next()"),
    flat.replace("first(); state = 2;", "if (flag) { first(); } state = 2;"),
    flat.replace("case 1: return 99; break;", "case 1: other(); state = 0; break;"),
    flat.replace("case 1: return 99; break;", "default: return 99; break;"),
    flat.replace("case 1: return 99; break;", "case 1: return 99; break;").replace("int state = 0;", "int state = runtime_state();"),
]
for source in unsafe:
    assert module.recover(source) == (source, 0), (source, module.recover(source))

# CLI creates a separate tree and a report; source remains byte-for-byte unchanged.
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp) / "in"
    dest = Path(tmp) / "out"
    root.mkdir()
    (root / "sample.c").write_text(flat)
    subprocess.run([sys.executable, str(path), str(root), str(dest)], check=True)
    assert (root / "sample.c").read_text() == flat
    assert "first();" in (dest / "sample.c").read_text()
    assert "dispatcher-recovery-report.tsv" in {p.name for p in dest.iterdir()}
print("DISPATCHER RECOVERY TESTS: 10/10 passed")

# Dispatcher-like text inside comments and literals must never be parsed as code.
decoy = '''int g(void) {
  const char *s = "while (1) { switch (state) { case 0: fake(); state = 1; break; } }";
  /* while (1) { switch (state) { case 0: fake(); state = 1; break; } } */
  return 0;
}'''
assert module.recover(decoy) == (decoy, 0)


# Reconstruct a branching acyclic state graph into structured if/else code.
branching = """int choose(int flag) {
  int state = 0;
  while (1) {
    switch (state) {
      case 0: if (flag) { left(); state = 1; } else { right(); state = 2; } break;
      case 1: return 11; break;
      case 2: return 22; break;
    }
  }
}
"""
branch_out, branch_count = module.recover(branching)
assert branch_count == 1, (branch_count, branch_out)
assert "switch (state)" not in branch_out and "while (1)" not in branch_out
assert "if (flag)" in branch_out and "left();" in branch_out and "right();" in branch_out
assert branch_out.index("left();") < branch_out.index("return 11;")
assert branch_out.index("right();") < branch_out.index("return 22;")

# Cyclic and nested branching graphs remain untouched.
cyclic = branching.replace("state = 2;", "state = 0;")
assert module.recover(cyclic) == (cyclic, 0)
nested = branching.replace("if (flag) { left(); state = 1; }",
                           "if (flag) { if (other) { left(); } state = 1; }")
assert module.recover(nested) == (nested, 0)


# Compile and execute original/recovered branching fixtures to check behavior.
compiler = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
if compiler:
    harness = """
#include <stdio.h>
#include <stdlib.h>
void left(void) {}
void right(void) {}
int main(int argc, char **argv) {
  int flag = argc > 1 ? atoi(argv[1]) : 0;
  printf("%d\\n", choose(flag));
  return 0;
}
"""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        original_c = root / "original.c"
        recovered_c = root / "recovered.c"
        original_bin = root / "original"
        recovered_bin = root / "recovered"
        original_c.write_text(branching + harness)
        recovered_c.write_text(branch_out + harness)
        for source_file, binary_file in ((original_c, original_bin),
                                         (recovered_c, recovered_bin)):
            compiled = subprocess.run(
                [compiler, "-std=c11", "-O0", str(source_file), "-o", str(binary_file)],
                capture_output=True, text=True)
            assert compiled.returncode == 0, compiled.stderr
        for flag in (0, 1, -1, 7):
            original_value = subprocess.check_output([str(original_bin), str(flag)], text=True)
            recovered_value = subprocess.check_output([str(recovered_bin), str(flag)], text=True)
            assert original_value == recovered_value, (flag, original_value, recovered_value)
    print("DISPATCHER SEMANTIC EQUIVALENCE: 4/4 inputs matched")
else:
    print("DISPATCHER SEMANTIC EQUIVALENCE: skipped (no C compiler available)")
