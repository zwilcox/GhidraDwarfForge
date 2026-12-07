"""Demonstrate the rounding regression with a separately compiled fractional FloatPair on ARM64."""
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys

root=Path("build/machine-inputs/arm64")
fixture=root/"compiler/machines.exe"
hash_before=sha256(fixture.read_bytes()).hexdigest()
current=Path("src/test/pdb/machines/machines_cdb.py")
old=current.with_name("compiler_truncating_control.py")
old.write_bytes(subprocess.check_output(["git","show","043edb526b677ab5d95a1f0f5ab1c053e18d896f:"+current.as_posix()]))
out=Path("build/debugger")
def invoke(check,case):
    return subprocess.run([sys.executable,"-B",str(check),"--architecture","arm64","--compiler-reference-only","--inputs",str(root),
        "--out",str(out/case)],capture_output=True,text=True,timeout=210)
def captures(text,pattern):
    lines=re.sub(r"(?m)^(?:[0-9A-Fa-f]+:[0-9A-Fa-f]+> *)+","",text)
    value,=re.findall(pattern,lines,re.M)
    return value

former=invoke(old,"truncated")
if former.returncode:
    raise ValueError("Previous check did not reach the live values: "+former.stdout[-600:]+former.stderr[-600:])
changed=invoke(current,"exact")
if changed.returncode==0 or "Recovered homogeneous floating-point aggregate does not match its two components" not in changed.stderr:
    raise ValueError("Expected only the exact component assertion to fail: "+changed.stdout[-600:]+changed.stderr[-600:])
old_log=(out/"truncated/compiler/cdb.log").read_text(encoding="utf-8",errors="replace")
new_log=(out/"exact/compiler/cdb.log").read_text(encoding="utf-8",errors="replace")
former_values={part:int(captures(old_log,rf"^MACHINE-{part} (-?\d+)\s*$")) for part in ("LOW","HIGH")}
matches={part:int(captures(new_log,rf"^MACHINE-{part}-MATCH ([01])\s*$")) for part in ("LOW","HIGH")}
assert former_values=={"LOW":1,"HIGH":2} and matches=={"LOW":0,"HIGH":0}
assert sha256(fixture.read_bytes()).hexdigest()==hash_before
result={"fixtureValues":[1.5,2.5],"imageSha256":hash_before,"truncatingCheck":former_values,"exactMatch":matches,
        "checkedSourceSha256":sha256(current.read_bytes()).hexdigest()}
(out/"fractional-control.json").write_text(json.dumps(result,indent=4)+"\n")
print(json.dumps(result))
