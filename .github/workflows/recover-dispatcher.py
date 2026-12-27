#!/usr/bin/env python3
"""Conservative recovery of simple switch-dispatcher control-flow flattening.

Only rewrites a canonical while(1)/switch(state) dispatcher when every case is
straight-line code, each transition is a literal state assignment, the path
visits every case exactly once, and it ends in return/goto. All uncertain
constructs are copied unchanged. Original Ghidra output is never modified.
"""
import re
import sys
from pathlib import Path

LOOP = re.compile(r"\bwhile\s*\(\s*(?:1|true)\s*\)\s*\{")
SWITCH = re.compile(r"\bswitch\s*\(\s*([A-Za-z_]\w*)\s*\)\s*\{")
CASE = re.compile(r"\bcase\s+(-?(?:0[xX][0-9a-fA-F]+|\d+))\s*:")
INIT = re.compile(r"\b(?:u?int(?:8|16|32|64)?_t|int|long|short|unsigned)\s+({name})\s*=\s*(-?(?:0[xX][0-9a-fA-F]+|\d+))\s*;|\b{name}\s*=\s*(-?(?:0[xX][0-9a-fA-F]+|\d+))\s*;")

def matching(text, start, opening="{", closing="}"):
    depth, quote, escaped, line, block = 0, None, False, False, False
    i = start
    while i < len(text):
        c = text[i]
        n = text[i + 1] if i + 1 < len(text) else ""
        if line:
            if c == "\n": line = False
        elif block:
            if c == "*" and n == "/": block = False; i += 1
        elif quote:
            if escaped: escaped = False
            elif c == "\\": escaped = True
            elif c == quote: quote = None
        elif c == "/" and n == "/": line = True; i += 1
        elif c == "/" and n == "*": block = True; i += 1
        elif c in ("'", '"'): quote = c
        elif c == opening: depth += 1
        elif c == closing:
            depth -= 1
            if depth == 0: return i
        i += 1
    return None


def mask_noncode(text):
    """Replace comments and literals with spaces while preserving offsets."""
    out = list(text)
    i, quote, escaped, line, block = 0, None, False, False, False
    while i < len(text):
        c = text[i]
        n = text[i + 1] if i + 1 < len(text) else ""
        if line:
            if c == "\n": line = False
            elif c != "\r": out[i] = " "
        elif block:
            if c == "*" and n == "/":
                out[i] = out[i + 1] = " "
                block = False
                i += 1
            elif c not in "\r\n": out[i] = " "
        elif quote:
            if c not in "\r\n": out[i] = " "
            if escaped: escaped = False
            elif c == "\\": escaped = True
            elif c == quote: quote = None
        elif c == "/" and n == "/":
            out[i] = out[i + 1] = " "
            line = True
            i += 1
        elif c == "/" and n == "*":
            out[i] = out[i + 1] = " "
            block = True
            i += 1
        elif c in ("'", '"'):
            out[i] = " "
            quote = c
        i += 1
    return "".join(out)

def integer(value):
    return int(value, 0) if value.lower().startswith("0x") else int(value, 10)

def parse_transition_body(body, state):
    code = mask_noncode(body)
    match = re.search(
        rf"\b{re.escape(state)}\s*=\s*(-?(?:0[xX][0-9a-fA-F]+|\d+))\s*;\s*$",
        code)
    if not match:
        return None
    prefix = body[:match.start()].rstrip()
    prefix_code = code[:match.start()]
    if re.search(rf"\b{re.escape(state)}\b", prefix_code):
        return None
    if re.search(r"\b(if|for|while|do|switch|goto|return)\b|[{}]", prefix_code):
        return None
    return integer(match.group(1)), prefix


def parse_branch(statements, state):
    code = mask_noncode(statements)
    found = re.search(r"\bif\s*\(", code)
    if not found:
        return None
    prefix = statements[:found.start()].rstrip()
    prefix_code = code[:found.start()]
    if re.search(r"\b(if|for|while|do|switch|goto|return)\b|[{}]", prefix_code):
        return None
    open_paren = code.find("(", found.start())
    close_paren = matching(code, open_paren, "(", ")")
    if close_paren is None:
        return None
    cond = statements[open_paren + 1:close_paren].strip()
    then_open = close_paren + 1
    while then_open < len(code) and code[then_open].isspace():
        then_open += 1
    if then_open >= len(code) or code[then_open] != "{":
        return None
    then_end = matching(code, then_open, "{", "}")
    if then_end is None:
        return None
    pos = then_end + 1
    while pos < len(code) and code[pos].isspace():
        pos += 1
    if not re.match(r"else\b", code[pos:]):
        return None
    pos += 4
    while pos < len(code) and code[pos].isspace():
        pos += 1
    if pos >= len(code) or code[pos] != "{":
        return None
    else_end = matching(code, pos, "{", "}")
    if else_end is None or code[else_end + 1:].strip():
        return None
    then_transition = parse_transition_body(
        statements[then_open + 1:then_end], state)
    else_transition = parse_transition_body(
        statements[pos + 1:else_end], state)
    if then_transition is None or else_transition is None:
        return None
    return prefix, cond, then_transition, else_transition


def recover_loop(source, loop_match):
    loop_open = source.find("{", loop_match.start(), loop_match.end())
    loop_end = matching(source, loop_open)
    if loop_end is None: return None
    body = source[loop_open + 1:loop_end]
    code_body = mask_noncode(body)
    sm = SWITCH.search(code_body)
    if not sm: return None
    switch_open = body.find("{", sm.start(), sm.end())
    switch_end = matching(body, switch_open)
    if switch_end is None or body[switch_end + 1:].strip(): return None
    state = sm.group(1)
    before = mask_noncode(source[max(0, loop_match.start() - 512):loop_match.start()])
    init_re = re.compile(INIT.pattern.format(name=re.escape(state)))
    matches = list(init_re.finditer(before))
    if not matches: return None
    im = matches[-1]
    initial_text = next((g for g in reversed(im.groups()) if g is not None), None)
    if initial_text is None: return None
    initial = integer(initial_text)
    dispatch = body[switch_open + 1:switch_end]
    code_dispatch = mask_noncode(dispatch)
    labels = list(CASE.finditer(code_dispatch))
    if not labels or re.search(r"\bdefault\s*:", code_dispatch): return None
    cases = {}
    for i, label in enumerate(labels):
        key = integer(label.group(1))
        if key in cases: return None
        end = labels[i + 1].start() if i + 1 < len(labels) else len(dispatch)
        chunk = dispatch[label.end():end].strip()
        code_chunk = mask_noncode(chunk)
        if re.search(r"\bcase\b", code_chunk): return None
        if not re.search(r"\bbreak\s*;\s*$", code_chunk): return None
        statements = re.sub(r"\bbreak\s*;\s*$", "", chunk).strip()
        code_statements = mask_noncode(statements)
        transition = re.search(
            rf"\b{re.escape(state)}\s*=\s*(-?(?:0[xX][0-9a-fA-F]+|\d+))\s*;\s*$",
            code_statements)
        if transition and not re.search(r"[{}]|\b(if|for|while|do|switch|goto)\b", code_statements):
            next_state = integer(transition.group(1))
            code = statements[:transition.start()].rstrip()
            if not code: return None
            cases[key] = ("linear", next_state, code)
            continue
        if re.search(r"\b(return\b[^;]*;|goto\s+[A-Za-z_]\w*\s*;)\s*$", code_statements):
            if re.search(r"[{}]|\b(if|for|while|do|switch)\b", code_statements): return None
            cases[key] = ("terminal", None, statements)
            continue
        branch = parse_branch(statements, state)
        if branch is None: return None
        prefix, condition, then_transition, else_transition = branch
        if not condition: return None
        cases[key] = ("branch", prefix, condition, then_transition, else_transition)

    if initial not in cases: return None

    def render(current, active):
        if current in active or current not in cases:
            return None
        active = active | {current}
        item = cases[current]
        kind = item[0]
        if kind == "terminal":
            return item[2], {current}
        if kind == "linear":
            nxt, code = item[1], item[2]
            tail = render(nxt, active)
            if tail is None: return None
            text, visited = tail
            return code + "\n" + text, visited | {current}
        prefix, condition, then_edge, else_edge = item[1:]
        branches = []
        visited = {current}
        for nxt, code in (then_edge, else_edge):
            tail = render(nxt, active)
            if tail is None: return None
            tail_text, tail_seen = tail
            branches.append(code + ("\n" + tail_text if tail_text else ""))
            visited |= tail_seen
        rendered = (prefix + "\n" if prefix else "")
        rendered += f"if ({condition}) {{\n{branches[0]}\n}} else {{\n{branches[1]}\n}}"
        return rendered, visited

    result = render(initial, set())
    if result is None: return None
    replacement, visited = result
    if visited != set(cases): return None
    return source[:loop_match.start()] + "{\n" + replacement + "\n}" + source[loop_end + 1:]

def recover(source):
    count = 0
    while True:
        found = False
        for match in LOOP.finditer(mask_noncode(source)):
            updated = recover_loop(source, match)
            if updated is not None:
                source = updated
                count += 1
                found = True
                break
        if not found: return source, count

def main():
    if len(sys.argv) != 3:
        raise SystemExit("usage: recover-dispatcher.py <input-dir> <output-dir>")
    source_root, output_root = map(Path, sys.argv[1:])
    output_root.mkdir(parents=True, exist_ok=True)
    files = recovered = 0
    report = ["file\trecovered_dispatchers"]
    for path in sorted(source_root.rglob("*.c")):
        rel = path.relative_to(source_root)
        try: original = path.read_text(encoding="utf-8", errors="replace")
        except OSError: continue
        output, count = recover(original)
        target = output_root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(output, encoding="utf-8")
        files += 1
        recovered += count
        if count: report.append(f"{rel.as_posix()}\t{count}")
    (output_root / "dispatcher-recovery-report.tsv").write_text("\n".join(report) + "\n")
    print(f"Dispatcher recovery: {recovered} proven dispatchers across {files} C files.")
    print("Only fully linear, literal-state dispatchers were rewritten; uncertain code was preserved.")

if __name__ == "__main__":
    main()
