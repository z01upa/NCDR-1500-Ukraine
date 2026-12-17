"""Candidate-bound, detached CTY city envelope and disabled ZONE tokenizer fixture."""
import json,sys
from pathlib import Path
from cty_city_lab import profile,encode,audit_bytes,sha,need
import zone_lab
from ncdr_mac.native_container import parts,inflate
from tools.NCDR224_INDEPENDENT_VERIFIER import read

MP='947b2d1b1980a148ae22bebbc409b17eec6ec18dc5329720d171a8e58da2c3c2'
TOP='334806e4d4519f6481eacb270cc988eee37ae71a6405e6561d94c3209b273891'

def context(mp,receipt,polygon):
    for p in (mp,receipt,polygon):need(p.is_file() and not p.is_symlink(),'input path')
    raw=mp.read_bytes();report=receipt.read_bytes();pin=sha(report)
    need(sha(raw)==MP and pin==TOP,'wrong city revision or topology receipt')
    t=json.loads(report)
    need(t['candidate']==MP and t['bytes']==len(raw) and t['release']=='NO_GO','topology metadata')
    # Reuse the city-polygon validator's analytical extent; no prior output or manifest is consumed.
    from cty_city_lab import PIN
    from decimal import Decimal,ROUND_FLOOR,ROUND_CEILING
    geo=polygon.read_bytes()
    need(sha(geo)==PIN,'polygon changed')
    f,=json.loads(geo,parse_float=Decimal)['features']
    ring=[v for q in f['geometry']['coordinates'] for v in q]
    x,y=zip(*ring)
    bound=(min(x),min(y),max(x),max(y))
    need(list(bound)==f['bbox'],'polygon bounding box differs')
    extent=tuple(int((v*100000).to_integral_value(rounding=ROUND_FLOOR if i<2 else ROUND_CEILING)) for i,v in enumerate(bound))
    head,rows,_,streams=parts(raw)
    import struct
    x,y,X,Y=struct.unpack_from('<4i',head,94)
    need(x<=extent[0]<extent[2]<=X and y<=extent[1]<extent[3]<=Y,'city not covered by MP0 envelope')
    edges=nodes=0
    for r,s in zip(rows,streams,strict=True):
        g=read(inflate(s,r[5]))
        edges+=len(g['edges']);nodes+=len(g['nodes'])
    need(edges==t['checked_physical_edges'] and nodes==t['after']['nodes'],'independent S4/S5 count differs')
    return extent,dict(mp0_sha256=MP,topology_sha256=pin,polygon_sha256=PIN,parcels=len(rows),nodes=nodes,physical_edges=edges)

def run(mp0,topology_result,polygon,target,mode='verify'):
    mp,top,poly,target=map(Path,(mp0,topology_result,polygon,target))
    need(mode in ('build','verify') and target.resolve()!=mp.parent.resolve(),'detached modes only')
    extent,res=context(mp,top,poly)
    paths=[target/x for x in ('CTY.lab','ZONE.CFG.disabled','BOUND.json')]
    if mode=='build':
        target.mkdir()
        paths[0].write_bytes(encode(extent))
        paths[1].write_bytes(zone_lab.encode('khk'))
    need({x.name for x in target.iterdir()}=={x.name for x in paths[:2 if mode=='build' else 3]},'inventory')
    need(all(p.is_file() and not p.is_symlink() for p in paths[:2]),'output path')
    cty,zone=[p.read_bytes() for p in paths[:2]]
    logical=audit_bytes(cty,extent)
    fields=zone_lab.parse(zone)
    need(fields==dict(key='khk',mask=1),'ZONE disabled profile mismatch')
    res.update(resources={'CTY':sha(cty),'ZONE.CFG':sha(zone)},city_ordinal=0,city_extent=extent,cty_logical_sha256=logical,zone=fields,activation=False,DBVersion=None,native=False,release='NO_GO')
    payload=json.dumps(res,sort_keys=True,indent=2)+'\n'
    if mode=='build':paths[2].write_text(payload)
    need(paths[2].read_text()==payload,'manifest readback differs')
    return res

if __name__=='__main__':print(json.dumps(run(*sys.argv[1:]),sort_keys=True))
