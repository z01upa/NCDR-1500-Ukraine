"""Generate known spans for four configurable levels; do not manufacture a complete FEA."""
import contextlib,io,sys,json,hashlib,struct
from pathlib import Path
from spatial import build,view
from fea_records import records
def compile_levels(root,pitches):
    if len(pitches)!=4 or any(min(p)<=0 for p in pitches):
        raise ValueError('four positive pitches required')
    layers=[build(root,*p) for p in pitches]
    spans={}; pos=404
    payloads=[]
    for z,(parts,groups,meta) in enumerate(layers):
        spans[100+76*z]=parts[100]
        spans[172+76*z]=struct.pack('>I',pos)
        payloads.append((pos,groups))
        pos+=10*(len(groups)+1)
    for off,groups in payloads:
        directory=bytearray()
        for g in groups:
            raw=b''.join(g)
            directory+=struct.pack('>IIH',pos,len(raw),len(g))
            if raw:spans[pos]=raw
            pos+=len(raw)
        directory+=struct.pack('>I',pos)
        spans[off]=bytes(directory)
    return spans,layers

def main():
    if not __debug__:raise RuntimeError('assertions required')
    root=Path(sys.argv[2])
    source=Path(__file__).resolve().parents[2]/'omega-final/fea/native.py'
    if not source.is_file():source=Path(sys.argv[3]).parents[1]/'omega-final/fea/native.py'
    program=source.read_text().split('for poison in (0x5a,0xa5):')[0]
    old="abi={'r4':0x17100000,'r5':0}"
    assert program.count(old)==1
    program=program.replace(old,"abi={'r4':0x17100000,'r5':level}").replace("blob,72)[0]","blob,76*level+72)[0]")
    env={}
    with contextlib.redirect_stdout(io.StringIO()):exec(compile(program,str(source),'exec'),env)
    pitches=[(500,250),(400,200),(250,125),(125,64)]
    spans,layers=compile_levels(root,pitches)
    expected=sorted(i['sha256'] for i in json.loads((root/'CELL.json').read_bytes())['spans'])
    report=[]
    for fill in (0x5a,0xa5):
        env['fea']=view(spans,fill)
        with contextlib.redirect_stdout(io.StringIO()):
            env['blob']=env['table'](3,False)
            for level,(_,groups,meta) in enumerate(layers):
                env['level']=level
                sig=[]; count=0
                for i,g in enumerate(groups):
                    a,n,c=env['dirrow'](i)
                    b=env['dirrow'](i+1)
                    assert b[0]-a==n and c==len(g)
                    if not g:continue
                    x,y=struct.unpack_from('>ii',g[0],8)
                    assert env['grid'](x,y)==i
                    raw=b''.join(g)
                    env['dispatch']((a,n,c),b,raw)
                    sig.extend(hashlib.sha256(raw[u:v]).hexdigest() for u,v,_ in records(raw,c))
                    count+=1
                assert sorted(sig)==expected
                report.append(dict(fill=fill,level=level,shape=meta['shape'],occupied=count,records=len(sig),last_end=b[0]))
    print(json.dumps(dict(mp0=layers[0][2]['mp0'],pitches=pitches,scope='ISOLATED_FOUR_LEVEL_GRID_NOT_COMPLETE_FEA',runs=report),indent=2))
if __name__=='__main__':main()
