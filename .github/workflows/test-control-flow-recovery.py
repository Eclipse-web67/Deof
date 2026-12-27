#!/usr/bin/env python3
"""Known-answer tests for conservative constant-branch recovery."""
import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "recover_control_flow", Path(".github/workflows/recover-control-flow.py"))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

cases = [
    ("if (1) { return 7; } else { return 9; }", " return 7; "),
    ("if (0) { risky(); } else { safe(); }", " safe(); "),
    ("if (2 + 3 * 4 == 14) { yes(); } else { no(); }", " yes(); "),
    ("if (0 && unknown()) { a(); } else { b(); }", " b(); "),
    ("if (runtime_flag) { a(); } else { b(); }", None),
    ("if (x == 0) { a(); }", None),
    ("if (1) { if (0) { a(); } else { b(); } }", "  if (0) { a(); } else { b(); }  "),
]
for source, expected in cases:
    recovered, count = module.recover(source)
    if expected is None:
        assert recovered == source and count == 0, (source, recovered, count)
    else:
        assert recovered == expected and count >= 1, (source, recovered, count)

# Never interpret a function name containing "if" as a statement.
source = "int diff(int x) { return x; }"
assert module.recover(source) == (source, 0)
print(f"CONTROL-FLOW KNOWN-ANSWER TESTS: {len(cases) + 1}/{len(cases) + 1} passed")
