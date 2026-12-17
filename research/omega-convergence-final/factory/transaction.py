"""Compile a checked, deterministic and strictly non-installable map transaction."""
import argparse, subprocess, sys, tempfile, os, struct, hashlib, json
from pathlib import Path

def need(ok,why):
    if not ok: raise ValueError(why)

def check_spans(spans,groups,metadata,records):
    x,y,X,Y,dx,dy,w,h=struct.unpack('>8i',spans[100])
    directory=struct.unpack('>I',spans[172])[0]
    raw=spans[directory]
    need(len(raw)==10*w*h+4 and w*h==len(groups),'bad directory size')
    base=directory+10*(w*h+1)
    payload=spans[base]
    pos=0
    count=0
    for i in range(w*h):
        offset,length,n,end=struct.unpack_from('>IIHI',raw,i*10)
        need(offset==base+pos and end-offset==length and n==len(groups[i]),'bad spatial extent')
        data=payload[pos:pos+length]
        need(data==b''.join(groups[i]),'bad cell content')
        for a,b,r in records(data,n):
            u,v=r.anchor
            need(x<=u<X and y<=v<Y and (v-y)//dy*w+(u-x)//dx==i,'wrong cell')
            count+=1
        pos+=length
    need(pos==len(payload) and count==metadata['records'],'wrong totals')

def publish(stage,out):
    # No fallback to POSIX rename: even a concurrently created empty directory is protected.
    import ctypes
    libc=ctypes.CDLL(None,use_errno=True)
    a,b=os.fsencode(stage),os.fsencode(out)
    if sys.platform=='linux' and hasattr(libc,'renameat2'):
        rc=libc.renameat2(-100,a,-100,b,1) # AT_FDCWD, RENAME_NOREPLACE
    elif sys.platform=='darwin' and hasattr(libc,'renamex_np'):
        rc=libc.renamex_np(a,b,4) # RENAME_EXCL
    else: raise RuntimeError('atomic no-replace publication unavailable')
    if rc:
        code=ctypes.get_errno()
        raise OSError(code,os.strerror(code),str(out))

def multilevel(core,stage,records):
    sys.path.insert(0,str(Path(__file__).resolve().parent.parent/'fea'))
    from levels import compile_levels
    pitches=[(500,250),(400,200),(250,125),(125,64)]
    spans,layers=compile_levels(core,pitches)
    part=stage/'FourLevels.DETACHED_ONLY'
    part.mkdir()
    for off,content in spans.items(): (part/f'{off}.span').write_bytes(content)
    def at(off): return (part/f'{off}.span').read_bytes()
    cursor=404+sum(10*(len(groups)+1) for _,groups,_ in layers)
    expected_dir=404
    for z,(_,groups,meta) in enumerate(layers):
        x,y,X,Y,dx,dy,w,h=struct.unpack('>8i',at(100+76*z))
        index=struct.unpack('>I',at(172+76*z))[0]
        need(index==expected_dir and w*h==len(groups),'invalid grid reference')
        expected_dir+=10*(len(groups)+1)
        data=at(index)
        need(len(data)==10*len(groups)+4,'directory size')
        for i,group in enumerate(groups):
            begin,size,n,end=struct.unpack_from('>IIHI',data,i*10)
            need(begin==cursor and size==end-begin and n==len(group),'invalid multilevel extent')
            payload=at(begin) if size else b''
            need(payload==b''.join(group) and size==len(payload),'payload mismatch')
            for _,_,r in records(payload,n):
                u,v=r.anchor
                need(x<=u<X and y<=v<Y and (v-y)//dy*w+(u-x)//dx==i,'anchor mismatch')
            cursor=end
    return [meta for _,_,meta in layers]

def main():
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('root',type=Path)
    cli.add_argument('action',choices=('build','verify'))
    cli.add_argument('out',type=Path)
    cli.add_argument('--source',type=Path,required=True)
    cli.add_argument('--source-sha256',required=True)
    cli.add_argument('--city',required=True)
    cli.add_argument('--profile',choices=('uk','ascii'),required=True)
    cli.add_argument('--bbox',nargs=4,required=True)
    cli.add_argument('--budget',default=2500,type=int)
    cli.add_argument('--pitch',nargs=2,type=int,default=(500,250))
    cli.add_argument('--overrides',type=Path)
    cli.add_argument('--four-levels',action='store_true')
    a=cli.parse_args()
    need(__debug__ and all(0<q<2**31 for q in a.pitch),'invalid pitch or -O')
    root=a.root.resolve()
    ev=root/'evidence'
    sys.path[:0]=[str(ev/'omega-atlas/integration'),str(ev/'omega-final/fea'),str(ev/'omega-phoenix/factory'),str(root)]
    from atlas_job import canon,footprint,sha
    from spatial import build
    from fea_records import records
    out=a.out.absolute()
    need(out.name.endswith('.MAP_LAB_ONLY') and not out.is_symlink(),'expected .MAP_LAB_ONLY')
    if a.action=='build': need(not out.exists(),'no overwrite')
    with tempfile.TemporaryDirectory(dir=out.parent) as temp:
        stage=Path(temp)/'stage'
        stage.mkdir()
        atlas=stage/'Map.ATLAS_LAB_ONLY'
        cmd=[sys.executable,'-B',str(ev/'omega-atlas/integration/atlas_job.py'),str(root),'build',str(atlas),
            '--source',str(a.source),'--source-sha256',a.source_sha256,'--city',a.city,'--profile',a.profile,
            '--bbox',*a.bbox,'--budget',str(a.budget)]
        if a.overrides: cmd+=['--overrides',str(a.overrides)]
        subprocess.run(cmd,check=True,stdout=subprocess.DEVNULL)
        core=atlas/'core.LAB_ONLY'
        report=json.loads((core/'REPORT.json').read_bytes())
        actual={p.name:sha(p.read_bytes()) for p in (core/'resources').iterdir()}
        name='Address.NON_DRIVABLE_FIXTURE.mp0lab'
        need(set(actual)=={'CT','CL','RT','IOF','IL','RL','RD','CTY',name},'unsupported resource')
        need(actual==report['hashes'] and report['release']=='NO_GO','core mismatch')
        spans,groups,grid=build(core,*a.pitch)
        need((grid['mp0'],grid['revision'])==(actual[name],report['revision']),'geometry revision mismatch')
        part=stage/'Grid.DETACHED_ONLY'
        part.mkdir()
        for offset,data in spans.items(): (part/f'{offset}.span').write_bytes(data)
        check_spans({int(p.stem):p.read_bytes() for p in part.iterdir()},groups,grid,records)
        if a.four_levels: grid["additional_levels"]=multilevel(core,stage,records)
        inv=dict(grid=grid,files=footprint(stage),source=report['source_sha256'],release='NO_GO',
                 scope='ATLAS structural resources and single detached anchor grid',
                 incomplete=['implicit IOF/IL','full FEA','PDX','ZONE.CFG','native registration',
                             'exact location','transport semantics','guidance','optical reference'])
        if a.four_levels: inv["scope"]="ATLAS structural resources and detached anchor grids"
        digest=sha(canon(inv))
        (stage/'Transaction.json').write_bytes(canon(dict(inv,transaction=digest)))
        if a.action=='verify':
            need(footprint(out)==footprint(stage),'transaction mismatch')
        else:
            need(not os.path.lexists(out),'destination appeared')
            publish(stage,out)
        print(canon(dict(transaction=digest,mp0=actual[name],cells=grid['cells'],records=grid['records'],release='NO_GO')).decode(),end='')

if __name__=='__main__':
    main()
