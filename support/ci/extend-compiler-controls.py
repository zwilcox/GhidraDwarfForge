"""Read six additional real compiler outputs alongside the previous Windows/Linux 15-PDB bundle."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

root = Path.cwd()
base = root/"build/compiler-control-build"
dest = root/"build/pdb-semantic-inputs"
ref = root/"build/pdb-class-reference"
sys.path.insert(0,str(root/"src/test/pdb/release"))
from check_pretty import copy_compiler_pairs
sys.path.insert(0,str(root/"src/test/pdb/prototype"))
from build_prototype import TARGETS
source = root/"src/test/pdb/prototype/fixture.c"
def digest(p):
    return sha256(p.read_bytes()).hexdigest()
def read(p):
    return json.loads(p.read_bytes())
def command(directory,*args):
    subprocess.run(args,cwd=directory,check=True,timeout=90)
def directory(name):
    d=base/name
    d.mkdir(parents=True)
    return d
manifest=read(dest/"manifest.json")
assert len(manifest)==15
rows=[]
for arch,triple in TARGETS.items():
    d=directory(arch)
    command(d,"clang-18","--target="+triple,"-O0","-g","-gcodeview","-ffreestanding","-fno-stack-protector","-c",source,"-o","fixture.obj")
    command(d,"lld-link-18","/entry:entry","/subsystem:console","/nodefaultlib","/debug","/Brepro","/pdb:reference.pdb",
            "/pdbaltpath:analysis-symbols.pdb","/out:fixture.exe","fixture.obj")
    rows.append((f"pdb-export/diagnostics/{arch}/reference.pdb",d/"fixture.exe",d/"reference.pdb",digest(d/"fixture.exe"),None,None))
d=directory("names")
command(d,"clang-18","--target=x86_64-pc-windows-msvc","-g","-gcodeview","-O0","-fno-inline","-ffreestanding",
        "-fasynchronous-unwind-tables","-c",source,"-o","fixture.obj")
command(d,"lld-link-18","/nologo","/entry:entry","/subsystem:console","/nodefaultlib","/machine:x64","/debug:full",
        "/brepro","/pdb:reference.pdb","/pdbaltpath:fixture.pdb","/out:reference.exe","fixture.obj")
rows.append(("pdb-names/compiler/reference.pdb",d/"reference.exe",d/"reference.pdb",digest(d/"reference.exe"),None,None))
d=directory("lines")
steps=root/"src/test/pdb/lines"
command(d,"clang-18","--target=x86_64-pc-windows-msvc","-g","-gcodeview","-O0","-ffreestanding","-fno-stack-protector","-c",steps/"steps.c","-o","entry.obj")
command(d,"clang-18","--target=x86_64-pc-windows-msvc","-c",steps/"steps.s","-o","steps.obj")
command(d,"lld-link-18","/nologo","/entry:entry","/subsystem:console","/nodefaultlib","/machine:x64","/debug:full","/brepro",
        "/pdb:reference.pdb","/pdbaltpath:steps.pdb","/out:steps.exe","/export:write_steps","/export:missing_body","/export:after_gap","entry.obj","steps.obj")
rows.append(("pdb-lines/compiler/reference.pdb",d/"steps.exe",d/"reference.pdb",digest(d/"steps.exe"),None,None))
for arch in ("x64","arm64"):
    d=ref/arch
    meta=read(d/"reference.json")
    rows.append((f"pdb-classes/{arch}/compiler/classes.pdb",d/"classes.exe",d/"compiler.pdb",meta["imageSha256"],meta["pdbSha256"],None))
copy_compiler_pairs(rows,dest,manifest)
assert len(manifest)==21
name,exe,pdb,h,_,_=rows[0]
try:
    copy_compiler_pairs([(name,exe,rows[1][2],h,None,None)],base/"negative",{})
except ValueError as error:
    assert "differs from the original PE" in str(error),error
else:
    raise ValueError("Accepted a different compiler PDB for the original PE")
(dest/"manifest.json").write_text(json.dumps(manifest,indent=4,sort_keys=True)+"\n")
print("Six additional compiler PDBs matched the independently read module identities.")
