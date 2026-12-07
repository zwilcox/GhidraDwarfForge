"""Compare LLVM address lookups in the original executable with Ghidra's independent instruction listing."""
from hashlib import sha256
import json
from pathlib import Path, PureWindowsPath
import runpy
import shutil
import subprocess
import sys
import tempfile

def symbolizer(executable,addresses,*,missing=False):
    args=["llvm-symbolizer-18","--relative-address","--no-inlines","--output-style=JSON","--obj="+str(executable.resolve())]
    result=subprocess.run(args,cwd=executable.parent,input="".join(hex(rva)+"\n" for rva in addresses),text=True,
                          stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=90)
    if missing and result.returncode:
        message=(result.stderr+result.stdout).strip()
        assert len(addresses)==1 and "pdb" in message.lower(),(result.returncode,message)
        return {addresses[0]:("",0,"")},message
    result.check_returncode()
    rows=[json.loads(line) for line in result.stdout.splitlines()]
    assert len(rows)==len(addresses),(len(rows),len(addresses),result.stderr)
    found={}
    for rva,row in zip(addresses,rows):
        assert int(row["Address"],16)==rva,(rva,row)
        frames=row.get("Symbol",[])
        if frames:
            frame,=frames
            name=PureWindowsPath(frame.get("FileName","")).name
            found[rva]=(name if name not in ("?","??") else "",frame.get("Line",0),frame.get("FunctionName",""))
        else:
            found[rva]=("",0,"")
    return found,result.stderr

def lookup(folder,tools):
    listing=json.loads((folder/"listing.json").read_bytes())
    exports=json.loads((folder/"exports.json").read_bytes())
    current=json.loads((folder/"validation.json").read_bytes())
    logical=(folder/"logical.c").read_bytes()
    pub=runpy.run_path(str(tools/"lines/check_lines.py"))["published_files"]
    models={}
    for layout in ("single","split"):
        inputs=folder/"inputs"/layout
        exe=inputs/"steps.exe"
        manifest=json.loads((inputs/"manifest.json").read_bytes())
        assert sha256(exe.read_bytes()).hexdigest()==manifest["files"]["steps.exe"]
        _,locations=pub(inputs,logical,layout=="split","steps.pdb.c")
        expected={}
        for row in listing["rows"]:
            for rva in range(row["rva"],row["rva"]+row["length"]):
                assert rva not in expected
                expected[rva]=locations[row["line"]]
        controls={exports["missing_body"],min(expected)-1,max(expected)+1}
        controls.update(neighbor for rva in expected for neighbor in (rva-1,rva+1) if neighbor not in expected)
        seek=sorted(set(expected)|controls)
        actual,err=symbolizer(exe,seek)
        missing={hex(rva):[position,actual[rva]] for rva,position in expected.items() if actual[rva][:2]!=position}
        unexpected={hex(rva):actual[rva] for rva in sorted(controls) if actual[rva][0] or actual[rva][1]}
        stops=[dict(stop,observed=actual[stop["rva"]]) for stop in current[layout]["stops"]]
        assert len(stops)==4 and expected[stops[0]["rva"]]==(stops[0]["file"],stops[0]["line"])
        with tempfile.TemporaryDirectory(dir=folder) as temp:
            copy=Path(temp)/"steps.exe"
            shutil.copyfile(exe,copy)
            without,negative_err=symbolizer(copy,[stops[0]["rva"]],missing=True)
            assert without[stops[0]["rva"]][:2]==("",0),without
            shutil.copyfile(folder/"compiler/reference.pdb",copy.with_suffix(".pdb"))
            entries=[row["rva"] for row in listing["rows"] if row["function"]=="entry"]
            assert entries
            compiler,ref_err=symbolizer(copy,entries)
            assert all(name=="steps.c" and line>0 and fn=="entry" for name,line,fn in compiler.values()),(compiler,ref_err)
        if missing:
            print("Examples of different mapped rows",list(missing.items())[:3],flush=True)
        if unexpected:
            print("Examples of resolved gaps",list(unexpected.items())[:5],flush=True)
        print(layout,"mapped bytes",len(expected),"matching",len(expected)-len(missing),"gaps",len(controls),
              "resolved gaps",len(unexpected),"missing-PDB control",without,flush=True)
        models[layout]=dict(mapped=len(expected),gaps=len(controls),mappedMismatches=missing,resolvedGaps=unexpected,
                            failedRva=exports["missing_body"],failedLookup=actual[exports["missing_body"]],stops=stops,
                            negative=without[stops[0]["rva"]],diagnostic=err,negativeDiagnostic=negative_err,compiler=compiler)
    return models

if __name__=="__main__":
    output=Path(sys.argv[2])
    models=lookup(Path(sys.argv[1]).resolve(),Path(__file__).resolve().parents[1])
    output.write_text(json.dumps(models,indent=4)+"\n")
