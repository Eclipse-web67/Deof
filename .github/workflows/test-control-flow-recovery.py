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
    ("if (1) { if (0) { a(); } else { b(); } }", "  b();  "),
]
for source, expected in cases:
    recovered, count = module.recover(source)
    if expected is None:
        assert recovered == source and count == 0, (source, recovered, count)
    else:
        assert recovered == expected and count >= 1, (source, recovered, count)

# Prove simple symbolic opaque predicates without evaluating runtime values.
symbolic_cases = [
    ("int x; if (x == x) { yes(); } else { no(); }", " yes(); "),
    ("int x; if (x != x) { no(); } else { yes(); }", " yes(); "),
    ("if (x && !x) { no(); } else { yes(); }", " yes(); "),
    ("if (x || !x) { yes(); } else { no(); }", " yes(); "),
    ("int x, y; if (x == y) { a(); } else { b(); }", None),
    ("float x; if (x == x) { a(); } else { b(); }", None),
    ("if (check() == check()) { a(); } else { b(); }", None),
    ("volatile int x; if (x == x) { a(); } else { b(); }", None),
]
for source, expected in symbolic_cases:
    recovered, count = module.recover(source)
    if expected is None:
        assert recovered == source and count == 0, (source, recovered, count)
    else:
        assert recovered.endswith(expected) or recovered == expected, (source, recovered, count)

# Never interpret a function name containing "if" as a statement.
source = "int diff(int x) { return x; }"
assert module.recover(source) == (source, 0)
# Keyword-like text and braces inside comments/strings must never be rewritten.
source = 'const char *s = "if (0) { fake(); }"; // if (1) { also_fake(); }\\n'
assert module.recover(source) == (source, 0)
source = '/* if (0) { fake(); } */ int f(void) { return 1; }'
assert module.recover(source) == (source, 0)
print(f"CONTROL-FLOW KNOWN-ANSWER TESTS: {len(cases) + len(symbolic_cases) + 3}/{len(cases) + len(symbolic_cases) + 3} passed")
