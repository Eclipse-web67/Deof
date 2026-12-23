#!/usr/bin/env bash
set -euo pipefail
SLICE="$1"; AN="$2"; W="$PWD/wo"; mkdir -p "$W/out"
SF="$PWD/slices/s-0${SLICE}"
test -f "$SF" || { echo "Missing slice file: $SF"; exit 1; }
echo "slice $SLICE — $(wc -l < "$SF") functions"

cat > "$W/Deof.java" <<'JAVA'
import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import java.io.*;
import java.nio.file.*;
public class Deof extends GhidraScript{
 public void run()throws Exception{
  String od=System.getenv("DEO_OUT");
  new File(od).mkdirs();
  DecompInterface di=new DecompInterface();di.openProgram(currentProgram);
  FunctionManager fm=currentProgram.getFunctionManager();
  int n=0,ok=0;
  for(String l:Files.readAllLines(Paths.get(System.getenv("DEO_SLICE")))){
   try{
    Function f=fm.getFunctionAt(toAddr(l.split("\\t")[0]));
    if(f==null)continue;n++;
    DecompileResults r=di.decompileFunction(f,30,monitor);
    if(r!=null&&r.decompileCompleted())
     try(PrintWriter pw=new PrintWriter(new File(od,f.getName().replaceAll("[^A-Za-z0-9_.-]","_")+"_"+f.getEntryPoint()+".c"))){
      pw.println("// "+f.getName()+" @"+f.getEntryPoint());
      pw.println(r.getDecompiledFunction().getC());ok++;
     }
   }catch(Exception e){ println("Skipped function: "+e.getMessage()); }
  }
  println("DONE:"+ok+"/"+n);
 }
}
JAVA

DEO_OUT="$W/out" DEO_SLICE="$SF" "$HOME/.ghidra/support/analyzeHeadless" "$PWD/gp" "$AN" \
  -process -noanalysis -scriptPath "$W" -postScript Deof.java > "$W/d.log" 2>&1 \
  || { tail -50 "$W/d.log"; exit 1; }
echo "slice $SLICE done: $(find "$W/out" -type f | wc -l) source files"
echo "slice $SLICE completed" > "$W/out/_slice-$SLICE.txt"
