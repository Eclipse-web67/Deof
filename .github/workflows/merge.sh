#!/usr/bin/env bash
set -euo pipefail
AN="$1"
W="$PWD/wf"; O="$W/out"

# Bring in the full app bundle
mkdir -p "$O/15-Full-App-Bundle"
cp -r "$W/full"/* "$O/15-Full-App-Bundle/" 2>/dev/null || true

# Merge decompiled parts
mkdir -p "$O/09-ghidra"
cp -r "$W/d"/* "$O/09-ghidra/" 2>/dev/null || true

# Plain-English guide
cat > "$O/START-HERE-GUIDE.txt" <<TXT
=====================================================
  FULL DEOBFUSCATION DUMP — READ THIS FIRST
=====================================================

► THE APP ITSELF
  -----------------
  15-Full-App-Bundle/
    → The complete .app bundle, copied verbatim.
    → Includes: Info.plist, binary, frameworks,
      Assets.car, nibs, localization files, everything.

► THE SOURCE (ARCHITECTURE + LOGIC)
  -----------------
  04-headers/
    → Every Swift/ObjC class & method — the skeleton.
    → Biggest file = main class.
  09-ghidra/
    → Every function's body decompiled to C.
  08-selectors.txt
    → Every ObjC method name in the binary.
  08-classnames.txt
    → Every class name.
  05-swift-metadata.txt
    → Swift struct/enum layouts.

► APP CONFIG
  -----------------
  01-info.txt         → Info.plist
  01-frameworks.txt   → Linked SDKs
  01-entitlements.xml → Permissions & sandbox
  15-Full-App-Bundle/Info.plist
    → Raw plist file

► ASSETS (in 15-Full-App-Bundle/)
  -----------------
  Assets.car        → Images (needs a .car decoder)
  *.png / *.jpg     → Direct images
  *.ttf / *.otf     → Fonts
  *.mp3 / *.mp4     → Media

► STRINGS
  -----------------
  02-strings-all.txt       → All strings
  03-strings-interesting.txt → URLs, keys, endpoints
  07-localization.txt      → Every user text = feature map

► UI & LOGIC
  -----------------
  06-storyboards.txt  → UI outlets/actions
  11-emulated/        → Strings recovered from decryptors

► TIP
  -----------------
  Read order:
   1. 00-ARCHITECTURE.md
   2. 04-headers/ (biggest file first)
   3. 15-Full-App-Bundle/Info.plist
   4. 07-localization.txt
   5. 09-ghidra/ for specific method bodies
TXT

{
  echo ""
  echo "## Stats"
  echo "- Functions decompiled: $(ls "$O/09-ghidra"|wc -l)"
  echo "- Strings found: $(wc -l < "$O/02-strings-all.txt" 2>/dev/null||echo 0)"
  echo "- Header files: $(find "$O/04-headers" -type f 2>/dev/null|wc -l)"
  echo "- Full app bundle size: $(du -sh "$O/15-Full-App-Bundle"|cut -f1)"
} >> "$O/00-ARCHITECTURE.md"

cd "$W"
ZIP="${AN}-FULL-DUMP-$(date +%Y%m%d).zip"
zip -qr "$ZIP" out
echo "DONE: $W/$ZIP ($(du -h "$ZIP"|cut -f1))"
