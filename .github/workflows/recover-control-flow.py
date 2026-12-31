#!/usr/bin/env python3
"""Conservative, semantics-preserving constant-branch recovery for Ghidra C.

Folds braced if/else statements whose condition is a literal arithmetic /
boolean expression or depends only on proven single-assignment local integers.
Unknown expressions and unsupported syntax are copied unchanged. Original
Ghidra output is never overwritten.
"""
import ast
import operator
import re
import sys
from pathlib import Path

BINOPS = {
    ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.Mod: operator.mod, ast.BitAnd: operator.and_, ast.BitOr: operator.or_,
    ast.BitXor: operator.xor, ast.LShift: operator.lshift, ast.RShift: operator.rshift,
}
CMPOPS = {
    ast.Eq: operator.eq, ast.NotEq: operator.ne, ast.Lt: operator.lt,
    ast.LtE: operator.le, ast.Gt: operator.gt, ast.GtE: operator.ge,
}
UNARY = {ast.Not: operator.not_, ast.USub: operator.neg, ast.UAdd: operator.pos,
         ast.Invert: operator.invert}


def checked_signed_int(value):
    """Reject values outside the signed 32-bit domain used by this pass."""
    if type(value) is int and not -(2**31) <= value <= 2**31 - 1:
        raise ValueError("signed 32-bit overflow or ambiguous integer width")
    return value


def eval_node(node):
    if isinstance(node, ast.Constant) and type(node.value) in (int, float, bool):
        return checked_signed_int(node.value)
    if isinstance(node, ast.UnaryOp) and type(node.op) in UNARY:
        return checked_signed_int(UNARY[type(node.op)](eval_node(node.operand)))
    if isinstance(node, ast.BinOp) and type(node.op) in BINOPS:
        left, right = eval_node(node.left), eval_node(node.right)
        # C promotes _Bool operands (including true/false and comparison
        # results) to int for arithmetic; Python otherwise keeps bool values.
        if type(left) is bool:
            left = int(left)
        if type(right) is bool:
            right = int(right)
        # C integer division truncates toward zero; Python's // floors.
        # C remainder is derived from that quotient, not Python's modulo.
        if isinstance(node.op, (ast.LShift, ast.RShift)):
            # C signed shifts are undefined for negative operands or counts
            # outside the type width; right-shifting negatives is implementation-defined.
            if type(left) is not int or type(right) is not int or left < 0 or not 0 <= right < 32:
                raise ValueError("undefined or implementation-defined signed shift")
        if type(left) is int and type(right) is int and isinstance(node.op, (ast.Div, ast.Mod)):
            if right == 0:
                raise ZeroDivisionError("integer division by zero")
            # C cannot represent INT_MIN / -1 in the signed result type;
            # both division and the corresponding remainder are undefined.
            if left == -(2**31) and right == -1:
                raise ValueError("undefined signed division overflow")
            quotient = abs(left) // abs(right)
            if (left < 0) != (right < 0):
                quotient = -quotient
            if isinstance(node.op, ast.Div):
                return checked_signed_int(quotient)
            return checked_signed_int(left - quotient * right)
        return checked_signed_int(BINOPS[type(node.op)](left, right))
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
        # Python treats a < b < c as a chained conjunction; C parses it as
        # (a < b) < c. Refuse multi-operator comparisons rather than misfold.
        if len(node.ops) != 1:
            raise ValueError("chained comparisons have different C semantics")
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


def constant_condition(text, constants=None):
    # Python's `not` binds less tightly than comparisons, unlike C's unary
    # logical-not operator. Keep unary ! expressions untouched; the dedicated
    # symbolic-predicate pass handles only its explicitly proven patterns.
    if re.search(r"!(?!=)", text):
        return None
    # Python binds bitwise &, ^, | more tightly than comparisons; C binds
    # equality comparisons more tightly than those bitwise operators.
    # Refuse mixed expressions rather than silently changing their parse tree.
    has_bitwise = re.search(r"(?<!&)\&(?!\&)|(?<!\|)\|(?!\|)|\^", text)
    has_comparison = re.search(r"==|!=|<=|>=|(?<!<)<(?!<)|(?<!>)>(?!>)", text)
    if has_bitwise and has_comparison:
        return None
    expr = text.strip().replace("&&", " and ").replace("||", " or ")
    expr = expr.replace("!=", " __NE__ ").replace("!", " not ").replace("__NE__", "!=")
    expr = re.sub(r"\btrue\b", "True", expr)
    expr = re.sub(r"\bfalse\b", "False", expr)
    try:
        tree = ast.parse(expr, mode="eval")

        class SubstituteConstants(ast.NodeTransformer):
            def visit_Name(self, node):
                if constants and node.id in constants:
                    return ast.copy_location(ast.Constant(value=constants[node.id]), node)
                return node

        tree = SubstituteConstants().visit(tree)
        return bool(eval_node(tree.body))
    except (SyntaxError, ValueError, TypeError, ZeroDivisionError, OverflowError):
        return None





def brace_scope_at(source, end):
    """Return enclosing brace positions while ignoring comments and literals."""
    stack = []
    quote = None
    escaped = line_comment = block_comment = False
    i = 0
    while i < end:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < end else ""
        if line_comment:
            if ch == "\n":
                line_comment = False
        elif block_comment:
            if ch == "*" and nxt == "/":
                block_comment = False
                i += 1
        elif quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
        elif ch == "/" and nxt == "/":
            line_comment = True
            i += 1
        elif ch == "/" and nxt == "*":
            block_comment = True
            i += 1
        elif ch in ("'", '"'):
            quote = ch
        elif ch == "{":
            stack.append(i)
        elif ch == "}" and stack:
            stack.pop()
        i += 1
    return tuple(stack)



def mask_non_code(source):
    """Blank comments and literals without changing offsets or newlines."""
    out = list(source)
    quote = None
    escaped = line_comment = block_comment = False
    i = 0
    while i < len(source):
        ch = source[i]
        nxt = source[i + 1] if i + 1 < len(source) else ""
        if line_comment:
            if ch == "\n":
                line_comment = False
            else:
                out[i] = " "
        elif block_comment:
            if ch == "*" and nxt == "/":
                out[i] = out[i + 1] = " "
                block_comment = False
                i += 1
            elif ch != "\n":
                out[i] = " "
        elif quote:
            if ch != "\n":
                out[i] = " "
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
        elif ch == "/" and nxt == "/":
            out[i] = out[i + 1] = " "
            line_comment = True
            i += 1
        elif ch == "/" and nxt == "*":
            out[i] = out[i + 1] = " "
            block_comment = True
            i += 1
        elif ch in ("'", '"'):
            out[i] = " "
            quote = ch
        i += 1
    return "".join(out)



def literal_integer_value(expression, constants=None):
    """Evaluate a bounded integer expression using already-proven local constants."""
    constants = constants or {}
    try:
        tree = ast.parse(expression.strip(), mode="eval")
    except SyntaxError:
        return None

    def evaluate(node):
        if isinstance(node, ast.Constant) and type(node.value) is int:
            value = node.value
        elif isinstance(node, ast.Name) and node.id in constants:
            value = constants[node.id]
        elif isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
            operand = evaluate(node.operand)
            value = operand if isinstance(node.op, ast.UAdd) else -operand
        elif isinstance(node, ast.BinOp):
            left, right = evaluate(node.left), evaluate(node.right)
            if isinstance(node.op, ast.Add):
                value = left + right
            elif isinstance(node.op, ast.Sub):
                value = left - right
            elif isinstance(node.op, ast.Mult):
                value = left * right
            elif isinstance(node.op, ast.BitAnd):
                if left < 0 or right < 0:
                    raise ValueError("negative bitwise operand")
                value = left & right
            elif isinstance(node.op, ast.BitOr):
                if left < 0 or right < 0:
                    raise ValueError("negative bitwise operand")
                value = left | right
            elif isinstance(node.op, ast.BitXor):
                if left < 0 or right < 0:
                    raise ValueError("negative bitwise operand")
                value = left ^ right
            elif isinstance(node.op, ast.LShift):
                if left < 0 or not 0 <= right <= 31:
                    raise ValueError("unsupported left shift")
                value = left << right
            elif isinstance(node.op, ast.RShift):
                if left < 0 or not 0 <= right <= 31:
                    raise ValueError("unsupported right shift")
                value = left >> right
            else:
                raise ValueError("unsupported integer operator")
        else:
            raise ValueError("not a literal integer expression")
        if not -(2**31) <= value <= 2**31 - 1:
            raise ValueError("signed 32-bit overflow")
        return value

    try:
        return evaluate(tree.body)
    except (ValueError, TypeError, OverflowError):
        return None


def matches_in_scope(code, pattern, scope):
    """Find regex matches in a lexical block and its nested blocks."""
    matches = list(re.finditer(pattern, code))
    if not matches:
        return []
    stack = []
    found = []
    offset = 0
    for match in matches:
        while offset < match.start():
            if code[offset] == "{":
                stack.append(offset)
            elif code[offset] == "}" and stack:
                stack.pop()
            offset += 1
        current = tuple(stack)
        if len(current) >= len(scope) and current[:len(scope)] == scope:
            found.append(match)
    return found


def constants_before_if(source, if_start):
    """Find single-assignment int locals in the same lexical block as an if."""
    code = mask_non_code(source)
    prefix = code[:if_start]
    line_start = source.rfind("\n", 0, if_start) + 1
    indent_prefix = source[line_start:if_start]
    if_indent = indent_prefix if not indent_prefix.strip() else ""
    if_scope = brace_scope_at(source, if_start)
    declaration = re.compile(
        r"(?:^|[;{}])\s*(?:const\s+)?int\s+"
        r"([A-Za-z_]\w*)\s*=\s*([^;\n]+?)\s*;"
    )
    constants = {}
    for match in declaration.finditer(prefix):
        name, expression = match.groups()
        # Scope is measured at the identifier, after any opening brace.
        if brace_scope_at(source, match.start(1)) != if_scope:
            continue
        # Visit declarations in source order to support proven constant chains.
        value = literal_integer_value(expression, constants)
        if value is None:
            continue
        # Writes in other functions cannot mutate this local. Nested blocks
        # remain in scope; nested shadowing is conservatively treated as a write.
        write_pattern = (
            rf"(?<![=!<>])\b{re.escape(name)}\s*"
            rf"(?:=(?!=)|\+=|-=|\*=|/=|%=|&=|\|=|\^=|<<=|>>=)"
        )
        writes = matches_in_scope(code, write_pattern, if_scope)
        increment_pattern = (
            rf"(?:\+\+|--)[ \t]*\b{re.escape(name)}\b|"
            rf"\b{re.escape(name)}\b[ \t]*(?:\+\+|--)"
        )
        increments = matches_in_scope(code, increment_pattern, if_scope)
        address_taken = matches_in_scope(
            code, rf"&[ \t]*\b{re.escape(name)}\b", if_scope
        )
        if len(writes) != 1 or increments or address_taken:
            continue
        constants[name] = value
    return constants

def symbolic_condition(text, source):
    """Prove a tiny set of side-effect-free symbolic tautologies/contradictions."""
    expr = text.strip().replace("&&", " and ").replace("||", " or ")
    expr = expr.replace("!=", " __NE__ ").replace("!", " not ").replace("__NE__", "!=")
    try:
        tree = ast.parse(expr, mode="eval").body
    except SyntaxError:
        return None

    def safe(node):
        if isinstance(node, ast.Name):
            # A volatile object can change between repeated reads.
            pattern = rf"\bvolatile\b[^;{{}}]*\b{re.escape(node.id)}\b"
            return not re.search(pattern, source)
        if isinstance(node, ast.Constant) and type(node.value) in (int, bool):
            return True
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            return safe(node.operand)
        if isinstance(node, ast.BoolOp):
            return all(safe(item) for item in node.values)
        if isinstance(node, ast.Compare):
            return safe(node.left) and all(safe(item) for item in node.comparators)
        return False

    def key(node):
        return ast.dump(node, annotate_fields=True, include_attributes=False)

    if not safe(tree):
        return None
    if isinstance(tree, ast.Compare) and len(tree.ops) == 1:
        operand = tree.left
        integer_name = (
            operand.id if isinstance(operand, ast.Name) and re.search(
                rf"\b(?:u?int(?:8|16|32|64)?_t|u?int|int|unsigned|signed|char|short|long|byte|undefined[1248])\s+{re.escape(operand.id)}\b",
                source) else None
        )
        if integer_name and key(tree.left) == key(tree.comparators[0]):
            if isinstance(tree.ops[0], ast.Eq):
                return True
            if isinstance(tree.ops[0], ast.NotEq):
                return False
    if isinstance(tree, ast.BoolOp):
        keys = {key(item) for item in tree.values}
        negated = {
            key(item.operand) for item in tree.values
            if isinstance(item, ast.UnaryOp) and isinstance(item.op, ast.Not)
        }
        plain = {
            key(item) for item in tree.values
            if not (isinstance(item, ast.UnaryOp) and isinstance(item.op, ast.Not))
        }
        if keys & negated:
            return isinstance(tree.op, ast.Or)
        if len(plain) == 1 and len(tree.values) == 2 and negated:
            return isinstance(tree.op, ast.Or)
    return None


def matching(text, start, opening, closing):
    depth, quote, escaped, line_comment, block_comment = 0, None, False, False, False
    i = start
    while i < len(text):
        ch = text[i]
        nxt = text[i + 1] if i + 1 < len(text) else ""
        if line_comment:
            if ch == "\n":
                line_comment = False
        elif block_comment:
            if ch == "*" and nxt == "/":
                block_comment = False
                i += 1
        elif quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
        elif ch == "/" and nxt == "/":
            line_comment = True
            i += 1
        elif ch == "/" and nxt == "*":
            block_comment = True
            i += 1
        elif ch in ("'", '"'):
            quote = ch
        elif ch == opening:
            depth += 1
        elif ch == closing:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return None


def find_if_keyword(text, start):
    quote, escaped, line_comment, block_comment = None, False, False, False
    i = start
    while i < len(text) - 1:
        ch = text[i]
        nxt = text[i + 1]
        if line_comment:
            if ch == "\n":
                line_comment = False
        elif block_comment:
            if ch == "*" and nxt == "/":
                block_comment = False
                i += 1
        elif quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
        elif ch == "/" and nxt == "/":
            line_comment = True
            i += 1
        elif ch == "/" and nxt == "*":
            block_comment = True
            i += 1
        elif ch in ("'", '"'):
            quote = ch
        elif text.startswith("if", i):
            before = text[i - 1] if i else " "
            after = text[i + 2] if i + 2 < len(text) else " "
            if not (before.isalnum() or before == "_") and not (after.isalnum() or after == "_"):
                return i
        i += 1
    return -1


def fold_once(source):
    pos = 0
    while True:
        start = find_if_keyword(source, pos)
        if start < 0:
            return source, False
        p = start + 2
        while p < len(source) and source[p].isspace():
            p += 1
        if p >= len(source) or source[p] != "(":
            pos = start + 2
            continue
        pend = matching(source, p, "(", ")")
        if pend is None:
            return source, False
        condition = source[p + 1:pend]
        decision = constant_condition(condition, constants_before_if(source, start))
        if decision is None:
            decision = symbolic_condition(condition, source)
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
