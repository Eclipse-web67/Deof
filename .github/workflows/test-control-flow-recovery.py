#!/usr/bin/env python3
"""Known-answer tests for conservative constant-branch recovery."""
import importlib.util
import shutil
import subprocess
import tempfile
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "recover_control_flow", Path(".github/workflows/recover-control-flow.py"))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

cases = [
    ("if (1) { return 7; } else { return 9; }", " return 7; "),
    ("if (0) { risky(); } else { safe(); }", " safe(); "),
    ("if (2 + 3 * 4 == 14) { yes(); } else { no(); }", " yes(); "),
    ("if (-5 / 2 == -2) { c_division(); } else { wrong_floor(); }", " c_division(); "),
    ("if (-5 % 2 == -1) { c_remainder(); } else { wrong_modulo(); }", " c_remainder(); "),
    ("if (5 / -2 == -2) { c_negative_divisor(); } else { wrong_division(); }", " c_negative_divisor(); "),
    ("if (!1 < 2) { c_not_precedence(); } else { wrong_precedence(); }", None),
    ("if (!1 == 2) { c_not_equality(); } else { wrong_precedence(); }", None),
    ("if (!(1 < 2)) { c_not_grouped(); } else { wrong_precedence(); }", None),
    ("if (3 & 2 == 0) { c_bitwise_precedence(); } else { wrong_precedence(); }", None),
    ("if (3 ^ 2 == 0) { c_xor_precedence(); } else { wrong_precedence(); }", None),
    ("if (3 | 2 == 0) { c_or_precedence(); } else { wrong_precedence(); }", None),
    ("if (1 // 2\n) { c_line_comment(); } else { wrong_floor_division(); }", None),
    ("if ((1 < 2) / 2) { wrong_boolean_division(); } else { c_integer_promotion(); }", " c_integer_promotion(); "),
    ("if ((1 < 2) % -2 == 1) { c_remainder_promotion(); } else { wrong_boolean_remainder(); }", " c_remainder_promotion(); "),
    ("if (2 < 1 < 2) { python_chain(); } else { c_parse(); }", None),
    ("if (0 < 1 < 2) { python_chain(); } else { c_parse(); }", None),
    ("if (0x7fffffff + 1) { overflowed(); } else { not_proven(); }", None),
    ("if (0x40000000 * 4) { overflowed(); } else { not_proven(); }", None),
    ("if ((-1 << 1) == -2) { shifted(); } else { not_proven(); }", None),
    ("if ((1 << 32) == 0) { shifted(); } else { not_proven(); }", None),
    ("if ((1 >> -1) == 0) { shifted(); } else { not_proven(); }", None),
    ("if ((-4 >> 1) == -2) { shifted(); } else { not_proven(); }", None),
    ("if ((-2147483647 - 1) / -1) { undefined_division(); } else { not_proven(); }", None),
    ("if ((-2147483647 - 1) % -1) { undefined_remainder(); } else { not_proven(); }", None),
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

# Propagate only stable, single-assignment local integer values.
local_cases = [
    ("int flag = 1; if (flag == 1) { yes(); } else { no(); }",
     "int flag = 1;  yes(); "),
    ("int flag = (2 * 3) - 5; if (flag) { yes(); } else { no(); }",
     "int flag = (2 * 3) - 5;  yes(); "),
    ("int flag = 0x10 >> 2; if (flag == 4) { yes(); } else { no(); }",
     "int flag = 0x10 >> 2;  yes(); "),
    ("int first = 2; int second = first + 3; int third = second * 2; "
     "if (third == 10) { yes(); } else { no(); }",
     "int first = 2; int second = first + 3; int third = second * 2;  yes(); "),
    ("int flag = 0x7fffffff + 1; if (flag) { a(); } else { b(); }", None),
    ("int flag = 4 / 2; if (flag) { a(); } else { b(); }", None),
    ("int first = 2; int second = first + runtime_value; "
     "if (second) { a(); } else { b(); }", None),
    ("int f(void) {\n    int state = 0x2;\n    if (state) { return 7; } else { return 9; }\n}",
     "int f(void) {\n    int state = 0x2;\n     return 7; \n}"),
    ("int flag = 1; flag = 0; if (flag) { a(); } else { b(); }", None),
    ("int flag = 1; mutate(&flag); if (flag) { a(); } else { b(); }", None),
    ("{ int flag = 1; } if (flag) { a(); } else { b(); }", None),
    ("/* int flag = 1; */ if (flag) { a(); } else { b(); }", None),
    ('const char *s = "int flag = 1;"; if (flag) { a(); } else { b(); }', None),
    ("int flag = 1; if (flag) { flag = 0; } else { b(); }", None),
    ("int first(void) { int flag = 1; if (flag) { return 7; } else { return 9; } }\n"
     "int second(void) { int flag = 0; return flag; }",
     "int first(void) { int flag = 1;  return 7;  }\n"
     "int second(void) { int flag = 0; return flag; }"),
    ("int f(void) { int flag = 1; { flag = 0; } if (flag) { return 7; } else { return 9; } }", None),
]
for source, expected in local_cases:
    recovered, count = module.recover(source)
    if expected is None:
        assert recovered == source and count == 0, (source, recovered, count)
    else:
        assert recovered == expected and count == 1, (source, recovered, count)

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

# Compile original and recovered local-constant fixtures and compare behavior.
compiler = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
if compiler:
    semantic_source = r"""
#include <stdio.h>
int compute_true(int input) {
    int true_selector = (2 * 3) - 5;
    if (true_selector) { return input + 7; } else { return input - 9; }
}
int compute_false(int input) {
    int false_selector = (3 * 2) - 6;
    if (false_selector) { return input + 11; } else { return input - 13; }
}
int main(void) {
    for (int i = -2; i <= 2; ++i)
        printf("%d,%d\n", compute_true(i), compute_false(i));
    return 0;
}
"""
    semantic_recovered, semantic_count = module.recover(semantic_source)
    assert semantic_count == 2, (semantic_count, semantic_recovered)
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        outputs = []
        for label, code in (("original", semantic_source), ("recovered", semantic_recovered)):
            source_path = root / f"{label}.c"
            executable = root / label
            source_path.write_text(code, encoding="utf-8")
            subprocess.run([compiler, str(source_path), "-o", str(executable)],
                           check=True, capture_output=True, text=True)
            outputs.append(subprocess.run([str(executable)], check=True,
                                          capture_output=True, text=True).stdout)
        assert outputs[0] == outputs[1], (outputs[0], outputs[1])
    print("CONTROL-FLOW COMPILED SEMANTIC EQUIVALENCE: 5 inputs matched")
else:
    print("CONTROL-FLOW COMPILED SEMANTIC EQUIVALENCE: skipped (no C compiler)")

# Never interpret a function name containing "if" as a statement.
source = "int diff(int x) { return x; }"
assert module.recover(source) == (source, 0)
# Keyword-like text and braces inside comments/strings must never be rewritten.
source = 'const char *s = "if (0) { fake(); }"; // if (1) { also_fake(); }\n'
assert module.recover(source) == (source, 0)
source = '/* if (0) { fake(); } */ int f(void) { return 1; }'
assert module.recover(source) == (source, 0)
print(f"CONTROL-FLOW KNOWN-ANSWER TESTS: {len(cases) + len(local_cases) + len(symbolic_cases) + 3}/{len(cases) + len(local_cases) + len(symbolic_cases) + 3} passed")
