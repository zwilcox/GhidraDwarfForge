"""Report provisional branch coverage separately from the protected, single-revision CI measurement."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import xml.etree.ElementTree as ET
root=Path.cwd()
critical=json.loads((root/"src/test/coverage/critical-sources.json").read_bytes())
source="bfc2643090f1849e37dee1a1cc1ddd6dbafaeab2"
base="05aac215088e093cb20b4e1565247f00d399aa36"
earlier="2e672fcc99c654ff256597338a95765247ae05d6"
def git(*args):return subprocess.check_output(["git",*args],text=True).strip()
for path in ("src/main","src/portableTest","src/test/java","src/test/coverage/changed-code.py","build.gradle"):
    assert git("rev-parse",earlier+":"+path)==git("rev-parse",source+":"+path)==git("rev-parse","HEAD:"+path)
spec=importlib.util.spec_from_file_location("changed",root/"src/test/coverage/changed-code.py")
metric=importlib.util.module_from_spec(spec)
spec.loader.exec_module(metric)
changed={name.removeprefix("src/main/java/") for name in git("diff","--name-only",base,source,"--","src/main/java").splitlines()}
result={}
for label in ("candidate","previous","pe"):
    xml=ET.parse(label+".xml")
    rows={}
    for pkg in xml.findall(".//package"):
        for f in pkg.findall("sourcefile"):
            name=pkg.get("name")+"/"+f.get("name")
            rows[name]={c.get("type"):{key:int(c.get(key)) for key in ("covered","missed")} for c in f.findall("counter")}
    groups={}
    for group,names in critical["groups"].items():
        assert set(names)<=set(rows)
        groups[group]={}
        for kind in ("LINE","BRANCH"):
            covered=sum(rows[n].get(kind,{}).get("covered",0) for n in names)
            total=covered+sum(rows[n].get(kind,{}).get("missed",0) for n in names)
            groups[group][kind]=dict(covered=covered,total=total,percent=round(100*covered/total,3))
    # The diagnostic commit changes only this workflow and its helper files.
    # Its production and test trees were checked against the candidate above.
    delta=metric.report(root,base,git("rev-parse","HEAD"),Path(label+".xml"),critical["targets"]["substantialChangedLogic"])
    top=sorted(((n,rows[n].get("BRANCH",{}).get("missed",0)) for n in changed & rows.keys()),key=lambda x:(-x[1],x[0]))[:14]
    result[label]=dict(source=source,groups=groups,changed=delta,uncoveredChanged=top)
    print(label,json.dumps(groups["binaryAndLocationCorrectness"]),json.dumps(groups["fileTransactionsAndValidation"]),flush=True)
    print("Changed source coverage",label,delta["LINE"],delta["BRANCH"],flush=True)
    print("Changed source branches still unobserved",label,top[:7],flush=True)
p=Path("upstream/summary.json")
if p.is_file():
    actual=json.loads(p.read_bytes())
    result["upstream"]={k:actual[k] for k in ("cohort","targetsMet","changedCode","groups")}
    print("Track A changed source",actual["changedCode"]["LINE"],actual["changedCode"]["BRANCH"],flush=True)
Path("forecast.json").write_text(json.dumps(result,indent=4)+"\n")
