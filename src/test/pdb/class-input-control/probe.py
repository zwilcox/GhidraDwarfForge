"""Read the original Microsoft class hierarchy for the same images on Linux and Windows Ghidra."""
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from zipfile import ZipFile

root=Path.cwd()
out=root/"build/class-input-results"
out.mkdir(parents=True)
ghidra=Path(os.environ["GHIDRA_INSTALL_DIR"])
projects=out/"projects"
projects.mkdir()
(zipfile,)=list((root/"dist").glob("*.zip"))
with ZipFile(zipfile) as zf:
    zf.extractall(ghidra/"Ghidra/Extensions")
module=ghidra/"Ghidra/Extensions/GhidraDwarfForge"
headless=ghidra/"support"/("analyzeHeadless.bat" if os.name=="nt" else "analyzeHeadless")
scripts=root/"src/test/pdb/class-export"
old=root/"src/test/pdb/class-input-control"
result={}
for arch,machine in (("x64",0x8664),("arm64",0xaa64)):
    reference=root/"build/class-reference"/arch
    metadata=json.loads((reference/"reference.json").read_bytes())
    assert metadata["target"]==arch and metadata["machine"]==machine
    image=out/"original fixture"/arch/"classes.exe"
    image.parent.mkdir(parents=True)
    shutil.copyfile(reference/"classes.exe",image)
    digest=lambda:sha256(image.read_bytes()).hexdigest()
    assert digest()==metadata["imageSha256"]
    for attempt,path in (("previous",old),("corrected",scripts)):
        project=arch+attempt
        arguments=[headless,projects,project,"-import",image,"-scriptPath",path,"-postScript","ProbeMsvcRtti.java"]
        if attempt=="corrected":
            arguments.append(image)
        arguments.append("-deleteProject")
        found=subprocess.run(arguments,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=150)
        log=out/(arch+"-"+attempt+".log")
        log.write_bytes(found.stdout)
        assert found.returncode==0,(found.returncode,log)
        text=found.stdout.decode("utf-8",errors="replace")
        witnesses=re.findall(r"ProbeMsvcRtti\.java> ORIGINAL_MSVC_HIERARCHY ([^\r\n]+)",text)
        if attempt=="previous" and os.name=="nt":
            assert not witnesses and "java.nio.file.InvalidPathException: Illegal char <:>" in text and "/classes.exe" in text,log
        else:
            if len(witnesses)!=1:
                print(text[-5000:])
                raise ValueError("Missing class hierarchy evidence for "+arch+" "+attempt)
            result[arch]=dict(imageSha256=digest(),machine=machine,hierarchy=witnesses[0].strip(),
                              javaclassSha256=sha256((scripts/"ProbeMsvcRtti.java").read_bytes()).hexdigest())
        assert digest()==metadata["imageSha256"]
result.update(distributionSha256=sha256(zipfile.read_bytes()).hexdigest(),
              installedJarSha256=sha256((module/"lib/GhidraDwarfForge.jar").read_bytes()).hexdigest(),
              host=os.name)
(out/"result.json").write_text(json.dumps(result,indent=4)+"\n")
print("Read the native x64 and ARM64 MSVC hierarchies from the original executables.",result)
