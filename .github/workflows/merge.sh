#!/usr/bin/env bash
set -euo pipefail
AN="$1"; W="$PWD/wf"; O="$W/out"
mkdir -p "$O/09-ghidra"
cp -r "$W/d"/* "$O/09-ghidra/" 2>/dev/null || true
[ -d "$O/11-emulated" ] || mkdir -p "$O/11-emulated"
{
  echo ""
  echo "## Stats"
  echo "- Functions: $(ls "$O/09-ghidra"|wc -l)"
  echo "- Strings: $(wc -l < "$O/02-strings-all.txt" 2>/dev/null||echo 0)"
  echo "- Headers: $(find "$O/04-headers" -type f 2>/dev/null|wc -l)"
} >> "$O/00-ARCHITECTURE.md"
cd "$W"
ZST="${AN}-FULL-$(date +%Y%m%d).tar.zst"
tar -cf - out | zstd -T0 -19 -o "$ZST"
echo "DONE: $W/$ZST ($(du -h "$ZST"|cut -f1))"
