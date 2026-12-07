"""Compile an independent x64 PDB with the three witness names used by the M2 WinDbg oracle."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

base=Path.cwd()
sys.path.insert(0,str(base/"src/test/pdb/names"))
from build_dbi_fixture import linked_rvas

out=base/"build/names-reference"
symbols=out/"inputs/symbols"
witness=out/"compiler"
symbols.mkdir(parents=True)
witness.mkdir()
image=symbols/"fixture.exe"
pdb=symbols/"fixture.pdb"
subprocess.run(["clang-18","--target=x86_64-pc-windows-msvc","-g","-gcodeview","-O0","-fno-inline",
    "-ffreestanding","-fasynchronous-unwind-tables","-Dentry=curated_entry","-Dscale=curated_scale",
    "-Dglobal_counter=curated_counter","-c",base/"src/test/pdb/prototype/fixture.c","-o","fixture.obj"],cwd=witness,check=True)
subprocess.run(["lld-link-18","/nologo","/entry:curated_entry","/subsystem:console","/nodefaultlib","/machine:x64",
    "/debug:full","/brepro","/pdb:"+str(pdb),"/pdbaltpath:fixture.pdb","/out:"+str(image),"fixture.obj"],cwd=witness,check=True)
records=subprocess.check_output(["llvm-pdbutil-18","pdb2yaml","--modules","--module-syms","--publics-stream",pdb],text=True)
(witness/"compiler-records.yaml").write_text(records)
# The linker supplied the section/offset/length. Adapt just the three source spellings to the existing fixture reader.
names={"curated_entry":"entry","curated_scale":"scale","curated_counter":"global_counter"}
for current,source in names.items():
    pattern=r"^(\s*(?:Name|DisplayName):[ \t]+)"+current+r"([ \t]*)$"
    records,count=re.subn(pattern,lambda m:m[1]+source+m[2],records,flags=re.M)
    if count<1:
        raise ValueError("Compiler did not define "+current)
preferred,rvas=linked_rvas(image,records)
unwind=subprocess.check_output(["llvm-readobj-18","--unwind",image],text=True)
assert unwind.count("RuntimeFunction {")>=2
(witness/"unwind.txt").write_text(unwind)
row={"pdb":pdb.name,"rvas":rvas,"sha256":{p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in (image,pdb)}}
(out/"inputs/manifest.json").write_text(json.dumps(row,indent=4)+"\n")
print(json.dumps(row),flush=True)
