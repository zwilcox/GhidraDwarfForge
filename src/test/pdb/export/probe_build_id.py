"""Run independent cdb sessions on the same real PE and PDB, retaining the loader's runtime bounds."""
import os,sys,json,shutil,hashlib,re,subprocess
from pathlib import Path
from pathlib import PureWindowsPath
sys.path.insert(0,str(Path.cwd()/'src/test/pdb/export'))
from empty_pdb_cdb import observe,find_cdb
base=Path('build/probe-inputs').resolve()
arch=sys.argv[1]
case=base/arch/'forced-build-id'
src=case/'fixture.exe'
manifest=json.loads((base/arch/'manifest.json').read_bytes())['forced-build-id']
for name,field in [('fixture.exe','imageSha256'),('fixture.pdb','pdbSha256')]:
    assert hashlib.sha256((case/name).read_bytes()).hexdigest()==manifest[field]
cdb=find_cdb(None,arch)
assert cdb.parent.name.lower()==arch
out=Path('build/build-id-probe').resolve()
out.mkdir(parents=True)
for name,opts,options,cmd,pdbname in [
    ('force-everything-in-process',[],'.symopt+0x40\n.symopt+0x80\n.symopt-0x20000','.reload /i fixture.exe=${ForgeBase},4000','fixture.pdb'),
    ('force-everything-at-start',['-sicv','-sflags','0x000000c3'],'.symopt+0xc0','.reload /u .exe\n.reload /i {image}=${ForgeBase},4000','fixture.pdb'),
    ('default-strict-module-name',[],'.symopt+0x400','ld * /f fixture.pdb','fixture.pdb'),
    ('force-dot-exe',['-sicv'],'.symopt+0x40','.reload /i .exe','fixture.pdb'),
    ('force-plain-name',[],'.symopt+0x40','.reload /i /w fixture.exe=${ForgeBase},4000','fixture.pdb'),
    ('pdb-without-module',['-sicv'],'.symopt+0xc0','.reload /u .exe\n.reload /f {pdb}=${ForgeBase},4000','fixture.pdb'),
    ('reload-from-unloaded-image',[],'.symopt+0x40','.reload /u .exe\n.reload /f /i /s {image}=${ForgeBase},4000','fixture.pdb'),
    ('ignore-cv',[],'.symopt+0x80','.reload /i','fixture.pdb'),
    ('ignore-cv-at-start',['-sicv'],'','.reload /i fixture.exe','fixture.pdb'),
    ('ignore-cv-file-at-base',['-sicv'],'.symopt-0x20000','.reload /i {image}=${ForgeBase},4000','fixture.pdb'),
    ('strict-file-at-base',[],'.symopt+0x400','.reload /f {image}=${ForgeBase},4000','fixture.pdb'),
    ('unload-and-load',[],'','.reload /u .exe\n.reload /i {image}=${ForgeBase},4000','fixture.pdb'),
    ('ignore-cv-unload-and-load',['-sicv'],'.symopt-0x20000','.reload /u .exe\n.reload /i {image}=${ForgeBase},4000','fixture.pdb'),
    ('pdb-direct',[],'','.reload /i {pdb}=${ForgeBase},4000','fixture.pdb'),
    ('pdb-direct-unload',[],'','.reload /u .exe\n.reload /i {pdb}=${ForgeBase},4000','fixture.pdb'),
    ('unqualified-pdb',['-sicv'],'','.reload /u .exe\n.reload /i fixture.pdb=${ForgeBase},4000','fixture.pdb'),
    ('dot-pdb',[],'.symopt+0x400','.reload /f','.pdb'),
    ('dot-pdb-force',[],'','.reload /i','.pdb'),
]:
    folder=out/name
    folder.mkdir()
    image=folder/'fixture.exe'
    pdb=folder/pdbname
    shutil.copyfile(src,image)
    shutil.copyfile(case/'fixture.pdb',pdb)
    script=out/(name+'.cdb')
    script.write_text('!sym noisy\n.symopt-0x400\n.symopt-0x40\n'+options+'\n.echo FORGE-RELOAD\nas /x ForgeBase poi(@$peb+0x10)\nal\n'+cmd.replace('{image}',str(image)).replace('{pdb}',str(pdb))+'\n.echo FORGE-LM\nlm v a (poi(@$peb+0x10))\n.echo FORGE-LMI\n!lmi poi(@$peb+0x10)\n.echo FORGE-END\nq\n',encoding='ascii')
    env={k:v for k,v in os.environ.items() if k.upper() not in {'_NT_SYMBOL_PATH','_NT_ALT_SYMBOL_PATH','_NT_EXECUTABLE_IMAGE_PATH'}}
    proc=subprocess.run([cdb,*opts,'-G','-y',folder,'-i',folder,'-c','$<'+str(script),image],cwd=out,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=90)
    log=proc.stdout.decode(errors='replace')
    (out/(name+'.log')).write_bytes(proc.stdout)
    try: seen=observe(log,PureWindowsPath(image),PureWindowsPath(pdb),'forced-build-id')
    except ValueError as e: seen={'error':str(e),'passed':False}
    print(name,json.dumps(seen),flush=True)
    in_reload=False
    for line in log.splitlines():
        if line=='FORGE-RELOAD':in_reload=True
        if line=='FORGE-LM':in_reload=False
        if in_reload and not re.search(r'(ntdll|kernelbase|kernel32|apphelp)',line,re.I):
            print(line[:500])
