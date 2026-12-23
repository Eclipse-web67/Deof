#!/usr/bin/env bash
set -euo pipefail
TAG="${1:?}"; NAME="${2:?}"
W="$PWD/wp"; O="$W/out"; F="$W/full"; C="$HOME/.cache/deof-tools"
mkdir -p "$W"/{unpacked,headers,slices,sel,assets,frameworks,plist,entitlements} "$O" "$F" "$C"
T0=$(date +%s)

gh release download "$TAG" --repo "${GITHUB_REPOSITORY}" --pattern "$NAME" --dir "$W/"
mv "$W/$NAME" "$W/app.ipa"
echo "IPA: $(du -h "$W/app.ipa"|cut -f1)"

( sudo apt-get update -qq && sudo apt-get install -y -qq unzip binutils python3-pip python3-venv default-jre-headless zstd file ripgrep ) &
( [ -f "$C/ipsw" ] || curl -fsSL "https://github.com/blacktop/ipsw/releases/latest/download/ipsw_linux_amd64.tar.gz" | tar -xz -C "$C" ipsw
  sudo cp "$C/ipsw" /usr/local/bin/ipsw ) &
( python3 -m venv "$W/.venv"; "$W/.venv/bin/pip" install -q --upgrade lief capstone angr ) &
( [ -d "$HOME/.ghidra" ] || { curl -fsSL -o "$C/gh.zip" "https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.2_build/ghidra_12.2_PUBLIC.zip"; unzip -q "$C/gh.zip" -d "$HOME/"; mv "$HOME/ghidra_12.2_PUBLIC" "$HOME/.ghidra"; } ) &
wait
source "$W/.venv/bin/activate"

unzip -o -q "$W/app.ipa" -d "$W/unpacked"
AD=$(find "$W/unpacked/Payload" -maxdepth 1 -name '*.app'|head -1)
BIN=$(file "$AD"/*|grep -E 'Mach-O'|head -1|cut -d: -f1)
AN=$(basename "$AD" .app)
echo "$AN" > "$W/an.txt"
echo "APP: $AN | BIN: $(du -h "$BIN"|cut -f1)"

# ═══ COPY THE FULL APP BUNDLE (everything inside the .app) ═══
cp -r "$AD"/* "$F/" 2>/dev/null || true

# ═══ ASSETS ═══
find "$AD" -maxdepth 1 \( -name '*.car' -o -name '*.png' -o -name '*.jpg' -o -name '*.ttf' -o -name '*.otf' -o -name '*.mp3' -o -name '*.mp4' -o -name '*.wav' -o -name '*.json' \) -exec cp {} "$W/assets/" \; 2>/dev/null || true
if [ -f "$AD/Assets.car" ]; then
  python3 -c "
import struct, os
try:
    from PIL import Image
except: exit(0)
" 2>/dev/null || true
fi

# ═══ FRAMEWORKS ═══
ls -la "$AD/Frameworks" 2>/dev/null > "$O/01-frameworks.txt" || true
if [ -d "$AD/Frameworks" ]; then
  cp -r "$AD/Frameworks" "$W/frameworks/" 2>/dev/null || true
fi

# ═══ PLIST ═══
python3 -c "import plistlib,pprint; pprint.pprint(plistlib.load(open('$AD/Info.plist','rb')))" > "$O/01-info.txt" 2>/dev/null || true
cp "$AD/Info.plist" "$W/plist/" 2>/dev/null || true

# ═══ ENTITLEMENTS (embedded) ═══
if command -v ldid >/dev/null 2>&1; then
  ldid -e "$BIN" > "$O/01-entitlements.xml" 2>/dev/null || true
elif command -v codesign >/dev/null 2>&1; then
  codesign -d --entitlements :- "$BIN" > "$O/01-entitlements.xml" 2>/dev/null || true
else
  # extract from binary using python
  python3 - "$BIN" "$O/01-entitlements.xml" <<'PY' 2>/dev/null || true
import sys, re
raw = open(sys.argv[1],"rb").read()
for m in re.finditer(rb'<\?xml.*?</plist>', raw, re.S):
    try:
        open(sys.argv[2],"w").write(m.group(0).decode("utf-8","ignore"))
        break
    except: pass
PY
fi

# ═══ EXTRACT STRINGS / NIB / LOCALIZATION / SELECTORS (parallel) ═══
( rg --no-mmap -a -o '[ -~]{6,}' "$BIN"|sort -u > "$O/02-strings-all.txt" 2>/dev/null || strings -a -n 6 "$BIN"|sort -u > "$O/02-strings-all.txt"
  rg -a 'https?://|api\.|/v[0-9]/|token|key|secret|decrypt' "$O/02-strings-all.txt"|sort -u > "$O/03-strings-interesting.txt" ) &
( find "$AD" \( -name '*.nib' -o -name '*.storyboardc' \) -print0|xargs -0 -P 4 -I{} sh -c 'echo "=== {} ==="; strings -a "{}"' > "$O/06-storyboards.txt" 2>/dev/null ) &
( find "$AD" -name '*.strings' -print0|xargs -0 -P 4 -I{} sh -c 'echo "=== {} ==="; python3 -c "import plistlib,pprint; pprint.pprint(plistlib.load(open(\"$1\",\"rb\")))" "$1" 2>/dev/null || strings "$1"' _ {} > "$O/07-localization.txt" ) &
( ipsw class-dump "$BIN" --output "$W/headers" 2>/dev/null; mkdir -p "$O/04-headers"; cp -r "$W/headers"/* "$O/04-headers/" 2>/dev/null ) &
( ipsw swift-info "$BIN" > "$O/05-swift-metadata.txt" 2>/dev/null ) &
( python3 - "$BIN" "$W/sel" <<'PY' > /dev/null 2>&1
import sys,os,lief
b,od=sys.argv[1],sys.argv[2];os.makedirs(od,exist_ok=True)
r=open(b,"rb").read();m=lief.parse(b)
if hasattr(m,"fat_header"):
 try:m=next(s for s in m if s.header.cpu_type==lief.MachO.CPU_TYPES.ARM64)
 except:pass
S,C=[],[]
for sec in m.sections:
 if sec.name=="__objc_methname":
  for x in sec.content.split(b"\0"):
   if 2<len(x)<200:
    try:t=x.decode("utf-8")
    except:continue
    if t.isprintable():S.append(t)
 if sec.name=="__objc_classname":
  for x in sec.content.split(b"\0"):
   if 0<len(x)<100:
    try:t=x.decode("utf-8")
    except:continue
    if t.isprintable():C.append(t)
open(od+"/s.txt","w").write("\n".join(sorted(set(S))))
open(od+"/c.txt","w").write("\n".join(sorted(set(C))))
PY
  cp "$W/sel/s.txt" "$O/08-selectors.txt" 2>/dev/null
  cp "$W/sel/c.txt" "$O/08-classnames.txt" 2>/dev/null ) &
wait

# ═══ GHIDRA IMPORT + EXPORT FUNCTIONS ═══
cat > "$W/Deof.java" <<'JAVA'
import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import java.io.*;
import java.nio.file.*;
public class Deof extends GhidraScript{
 public void run()throws Exception{
  String m=System.getenv("DEO_MODE"),od=System.getenv("DEO_OUT");
  if("export".equals(m)){
   try(PrintWriter pw=new PrintWriter(System.getenv("DEO_FUNCS"))){
    for(Function f:currentProgram.getFunctionManager().getFunctions(true))
     pw.println(f.getEntryPoint()+"\t"+f.getName());
   }return;
  }
  new File(od).mkdirs();
  DecompInterface di=new DecompInterface();di.openProgram(currentProgram);
  FunctionManager fm=currentProgram.getFunctionManager();
  int n=0,ok=0;
  for(String l:Files.readAllLines(Paths.get(System.getenv("DEO_SLICE")))){
   try{
    Function f=fm.getFunctionAt(toAddr(l.split("\t")[0]));
    if(f==null)continue;n++;
    DecompileResults r=di.decompileFunction(f,30,monitor);
    if(r!=null&&r.decompileCompleted())
     try(PrintWriter pw=new PrintWriter(new File(od,f.getName().replaceAll("[^A-Za-z0-9_.-]","_")+"_"+f.getEntryPoint()+".c"))){
      pw.println("// "+f.getName()+" @"+f.getEntryPoint());
      pw.println(r.getDecompiledFunction().getC());ok++;
     }
   }catch(Exception e){}
  }
  println("DONE:"+ok+"/"+n);
 }
}
JAVA

DEO_MODE=export DEO_FUNCS="$W/fn.txt" "$HOME/.ghidra/support/analyzeHeadless" "$W/gp" "$AN" \
  -import "$BIN" -max-cpu 4 -analysisTimeoutPerFile 600 -scriptPath "$W" -postScript Deof.java \
  > "$W/gh.log" 2>&1 || true
TOTAL=$(wc -l < "$W/fn.txt" 2>/dev/null || echo 0)
[ "$TOTAL" -eq 0 ] && { echo "ERROR: no functions"; cat "$W/gh.log"|tail -50; exit 1; }
split -n l/4 -d "$W/fn.txt" "$W/slices/s-"
echo "Sliced $TOTAL functions into 4"

# ═══ EMULATION (parallel) ═══
( python3 - "$BIN" "$O/11-emulated" <<'PY' > /dev/null 2>&1
import angr,claripy,json,sys,os,re
b,od=sys.argv[1],sys.argv[2];os.makedirs(od,exist_ok=True)
p=angr.Project(b,auto_load_libs=False);cfg=p.analyses.CFGFast(normalize=True,resolve_indirect_jumps=False)
pat=re.compile(r'(decrypt|decode|xor|unmask)',re.I)
R=[]
for fn in [f for f in cfg.kb.functions.values() if pat.search(f.name or "")][:100]:
 try:
  st=p.factory.call_state(fn.addr,claripy.BVV(0,64),claripy.BVV(0,64))
  sim=p.factory.simgr(st);sim.run(n=50)
  for s in (sim.deadended+sim.active):
   try:
    r=s.solver.eval(s.regs.x0)
    if 0<r<0xffffffff:
     mem=s.mem[r].string.concrete
     if mem and len(mem)>3:R.append({"fn":fn.name,"addr":hex(fn.addr),"s":mem.decode("utf-8","replace")})
   except:pass
 except:pass
open(od+"/recovered.json","w").write(json.dumps(R,indent=2,default=str))
PY
) &

# ═══ ARCHITECTURE DOC ═══
cat > "$O/00-ARCHITECTURE.md" <<MD
# $AN — $(date)
## Stats
- Total functions: $TOTAL
- Binary size: $(du -h "$BIN"|cut -f1)
- IPA size: $(du -h "$W/app.ipa"|cut -f1)
MD
wait
echo "Prepare done: $(( $(date +%s)-T0 ))s"
