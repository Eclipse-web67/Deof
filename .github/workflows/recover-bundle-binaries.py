#!/usr/bin/env python3
"""Run the conservative recovery passes over every completed embedded binary."""
import csv
import subprocess
import sys
from pathlib import Path


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: recover-bundle-binaries.py <binary-decompilation-root>")
    root = Path(sys.argv[1])
    script_dir = Path(__file__).resolve().parent
    control_flow = script_dir / "recover-control-flow.py"
    dispatcher = script_dir / "recover-dispatcher.py"
    rows = []
    for binary_dir in sorted(root.iterdir()):
        source = binary_dir / "functions"
        if not binary_dir.is_dir() or not source.is_dir():
            continue
        c_count = sum(1 for _ in source.rglob("*.c"))
        if not c_count:
            continue
        control_out = binary_dir / "control-flow-recovery"
        dispatcher_out = binary_dir / "dispatcher-recovery"
        subprocess.run([sys.executable, str(control_flow), str(source), str(control_out)],
                       check=True)
        subprocess.run([sys.executable, str(dispatcher), str(control_out), str(dispatcher_out)],
                       check=True)
        control_count = sum(1 for _ in control_out.rglob("*.c"))
        dispatcher_count = sum(1 for _ in dispatcher_out.rglob("*.c"))
        rows.append((binary_dir.name, c_count, control_count, dispatcher_count))
        print(f"{binary_dir.name}: {c_count} input C files; {control_count} control-flow; "
              f"{dispatcher_count} dispatcher outputs")
    report = root / "recovery-summary.tsv"
    with report.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.writer(stream, delimiter="\\t", lineterminator="\\n")
        writer.writerow(("binary_id", "input_c_files", "control_flow_c_files",
                         "dispatcher_c_files"))
        writer.writerows(rows)
    print(f"Embedded binary recovery: processed {len(rows)} binaries; report={report}")


if __name__ == "__main__":
    main()
