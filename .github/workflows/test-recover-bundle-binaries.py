#!/usr/bin/env python3
"""Integration test for recovery across multiple embedded binary outputs."""
import subprocess
import sys
import tempfile
from pathlib import Path

SCRIPT = Path(".github/workflows/recover-bundle-binaries.py")
FLAT = """int f(void) {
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

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp) / "14-binary-decompilation"
    for binary_id in ("framework-a", "library-b"):
        functions = root / binary_id / "functions"
        functions.mkdir(parents=True)
        (functions / "sample.c").write_text(FLAT, encoding="utf-8")
    # A timeout/empty binary must not prevent completed binaries from processing.
    (root / "empty-binary").mkdir(parents=True)
    subprocess.run([sys.executable, str(SCRIPT), str(root)], check=True)
    for binary_id in ("framework-a", "library-b"):
        base = root / binary_id
        assert (base / "functions" / "sample.c").read_text(encoding="utf-8") == FLAT
        control = (base / "control-flow-recovery" / "sample.c").read_text(encoding="utf-8")
        dispatcher = (base / "dispatcher-recovery" / "sample.c").read_text(encoding="utf-8")
        assert "switch (state)" not in dispatcher, (binary_id, dispatcher)
        assert "left();" in dispatcher and "right();" in dispatcher
        assert "switch (state)" in control
    report = (root / "recovery-summary.tsv").read_text(encoding="utf-8")
    assert "framework-a" in report and "library-b" in report
    assert "empty-binary" not in report
print("EMBEDDED BINARY RECOVERY INTEGRATION: 2/2 binaries passed; originals preserved")
