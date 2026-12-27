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
        if "{" in code_chunk or "}" in code_chunk or re.search(r"\b(if|for|while|do|switch|goto)\b", code_chunk):
            return None
        if re.search(r"\bcase\b", code_chunk): return None
        # Case body must end in break; and either a literal state update or terminal return.
        if not re.search(r"\bbreak\s*;\s*$", code_chunk): return None
        statements = re.sub(r"\bbreak\s*;\s*$", "", chunk).strip()
        code_statements = mask_noncode(statements)
        transition = re.search(
            rf"\b{re.escape(state)}\s*=\s*(-?(?:0[xX][0-9a-fA-F]+|\d+))\s*;\s*$",
            code_statements)
        if transition:
            next_state = integer(transition.group(1))
            code = statements[:transition.start()].rstrip()
            if not code: return None
            cases[key] = (next_state, code)
        elif re.search(r"\b(return\b[^;]*;|goto\s+[A-Za-z_]\w*\s*;)\s*$", code_statements):
            cases[key] = (None, statements)
        else:
            return None
    if initial not in cases: return None
    order, seen, current = [], set(), initial
    while current is not None:
        if current in seen or current not in cases: return None
        seen.add(current)
        nxt, code = cases[current]
        order.append(code)
        current = nxt
    if seen != set(cases): return None
    replacement = "\n".join(order)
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
