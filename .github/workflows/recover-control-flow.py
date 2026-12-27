#!/usr/bin/env python3
"""Conservative, semantics-preserving constant-branch recovery for Ghidra C.

Only folds braced if/else statements whose condition is a literal arithmetic /
boolean expression. Unknown expressions and all unsupported syntax are copied
unchanged. Original Ghidra output is never overwritten.
"""
import ast
import operator
import sys
from pathlib import Path

BINOPS = {
    ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
    ast.FloorDiv: operator.floordiv, ast.Div: operator.truediv,
    ast.Mod: operator.mod, ast.BitAnd: operator.and_, ast.BitOr: operator.or_,
    ast.BitXor: operator.xor, ast.LShift: operator.lshift, ast.RShift: operator.rshift,
}
CMPOPS = {
    ast.Eq: operator.eq, ast.NotEq: operator.ne, ast.Lt: operator.lt,
    ast.LtE: operator.le, ast.Gt: operator.gt, ast.GtE: operator.ge,
}
UNARY = {ast.Not: operator.not_, ast.USub: operator.neg, ast.UAdd: operator.pos,
         ast.Invert: operator.invert}


def eval_node(node):
    if isinstance(node, ast.Constant) and type(node.value) in (int, float, bool):
        return node.value
    if isinstance(node, ast.UnaryOp) and type(node.op) in UNARY:
        return UNARY[type(node.op)](eval_node(node.operand))
    if isinstance(node, ast.BinOp) and type(node.op) in BINOPS:
        return BINOPS[type(node.op)](eval_node(node.left), eval_node(node.right))
    if isinstance(node, ast.BoolOp):
        if isinstance(node.op, ast.And):
            for value in node.values:
                if not bool(eval_node(value)):
                    return False
            return True
        for value in node.values:
            if bool(eval_node(value)):
                return True
        return False
    if isinstance(node, ast.Compare):
        left = eval_node(node.left)
        for op, comp in zip(node.ops, node.comparators):
            if type(op) not in CMPOPS:
                raise ValueError("unsupported comparison")
            right = eval_node(comp)
            if not CMPOPS[type(op)](left, right):
                return False
            left = right
        return True
    raise ValueError("non-constant expression")


def constant_condition(text):
    expr = text.strip().replace("&&", " and ").replace("||", " or ")
    expr = expr.replace("!=", " __NE__ ").replace("!", " not ").replace("__NE__", "!=")
    expr = expr.replace("true", "True").replace("false", "False")
    try:
        tree = ast.parse(expr, mode="eval")
        return bool(eval_node(tree.body))
    except (SyntaxError, ValueError, TypeError, ZeroDivisionError, OverflowError):
        return None


def matching(text, start, opening, closing):
    depth, quote, escaped = 0, None, False
    for i in range(start, len(text)):
        ch = text[i]
        if quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
            continue
        if ch in ("'", '"'):
            quote = ch
        elif ch == opening:
            depth += 1
        elif ch == closing:
            depth -= 1
            if depth == 0:
                return i
    return None


def fold_once(source):
    pos = 0
    while True:
        start = source.find("if", pos)
        if start < 0:
            return source, False
        before = source[start - 1] if start else " "
        after = source[start + 2] if start + 2 < len(source) else " "
        if (before.isalnum() or before == "_") or (after.isalnum() or after == "_"):
            pos = start + 2
            continue
        p = start + 2
        while p < len(source) and source[p].isspace():
            p += 1
        if p >= len(source) or source[p] != "(":
            pos = start + 2
            continue
        pend = matching(source, p, "(", ")")
        if pend is None:
            return source, False
        decision = constant_condition(source[p + 1:pend])
        if decision is None:
            pos = pend + 1
            continue
        q = pend + 1
        while q < len(source) and source[q].isspace():
            q += 1
        if q >= len(source) or source[q] != "{":
            pos = pend + 1
            continue
        bend = matching(source, q, "{", "}")
        if bend is None:
            return source, False
        then_body = source[q + 1:bend]
        r = bend + 1
        while r < len(source) and source[r].isspace():
            r += 1
        else_body = ""
        end = bend + 1
        if source.startswith("else", r) and (r + 4 == len(source) or not (source[r + 4].isalnum() or source[r + 4] == "_")):
            e = r + 4
            while e < len(source) and source[e].isspace():
                e += 1
            if e < len(source) and source[e] == "{":
                eend = matching(source, e, "{", "}")
                if eend is None:
                    return source, False
                else_body = source[e + 1:eend]
                end = eend + 1
            else:
                pos = pend + 1
                continue
        replacement = then_body if decision else else_body
        return source[:start] + replacement + source[end:], True


def recover(source):
    changed = 0
    while True:
        source, did = fold_once(source)
        if not did:
            return source, changed
        changed += 1


def main():
    if len(sys.argv) != 3:
        raise SystemExit("usage: recover-control-flow.py <input-dir> <output-dir>")
    source_root, output_root = map(Path, sys.argv[1:])
    output_root.mkdir(parents=True, exist_ok=True)
    files = changed = 0
    report = ["file\tfolded_constant_branches"]
    for path in sorted(source_root.rglob("*.c")):
        rel = path.relative_to(source_root)
        try:
            original = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        recovered, count = recover(original)
        target = output_root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(recovered, encoding="utf-8")
        files += 1
        changed += count
        if count:
            report.append(f"{rel.as_posix()}\t{count}")
    (output_root / "recovery-report.tsv").write_text("\n".join(report) + "\n", encoding="utf-8")
    print(f"Control-flow pass: {changed} constant branches folded across {files} C files.")
    print("Only literal conditions were changed; all other code was preserved.")


if __name__ == "__main__":
    main()
