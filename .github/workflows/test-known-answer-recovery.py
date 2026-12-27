#!/usr/bin/env python3
"""Known-answer regression benchmark for Deof's static string recovery.

This proves exact recovery of fixture strings only. It does not claim runtime
execution, control-flow recovery, or whole-program deobfuscation.
"""
import base64
import csv
import subprocess
import sys
import tempfile
from pathlib import Path


SCRIPT = Path(".github/workflows/decode-strings.py")
CASES = {
    "base64": "https://api.example.com/v1/configuration",
    "hex": "credential configuration enabled",
    "url-percent": "https://api.example.com/configuration",
    "rot13": "credential configuration enabled",
    "reversed": "credential configuration enabled",
    "unicode-escape": "credential configuration enabled",
}


def fixtures():
    phrase = "credential configuration enabled"
    return [
        base64.b64encode(CASES["base64"].encode()).decode(),
        CASES["hex"].encode().hex(),
        "https%3A%2F%2Fapi.example.com%2Fconfiguration",
        "perqragvny pbasvthengvba ranoyrq",
        phrase[::-1],
        r"\u0063\u0072\u0065\u0064\u0065\u006e\u0074\u0069\u0061\u006c\u0020\u0063\u006f\u006e\u0066\u0069\u0067\u0075\u0072\u0061\u0074\u0069\u006f\u006e\u0020\u0065\u006e\u0061\u0062\u006c\u0065\u0064",
    ]


def main():
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        source, output = root / "encoded.txt", root / "decoded.tsv"
        source.write_text("\\n".join(fixtures()) + "\\n", encoding="utf-8")
        subprocess.run(
            [sys.executable, str(SCRIPT), str(source), str(output)],
            check=True,
        )
        with output.open(newline="", encoding="utf-8") as stream:
            rows = list(csv.DictReader(stream, delimiter="\\t"))

    recovered = {(row["method"], row["decoded_candidate"]) for row in rows}
    missing = set(CASES.items()) - recovered
    if missing:
        raise AssertionError(f"known-answer recovery missing: {sorted(missing)}")
    if len(CASES) != 6:
        raise AssertionError("benchmark fixture count changed unexpectedly")
    if any(row["verification"] != "candidate_only_not_runtime_verified" for row in rows):
        raise AssertionError("candidate verification labels were lost")
    if any(not row["encoded_source"] or not row["source_line"] for row in rows):
        raise AssertionError("candidate provenance was lost")
    print(f"KNOWN-ANSWER STRING RECOVERY: {len(CASES)}/{len(CASES)} exact fixtures recovered")
    print("Scope: static string transforms only; runtime behavior remains unverified.")


if __name__ == "__main__":
    main()
