"""Pack an isolated incidence-only parcel, explicitly not a navigation map."""
import json,sys,struct,hashlib
from pathlib import Path
from collections import defaultdict
import slots
from priority import require
from tools.NCDR224_NATIVE_PARCEL_WRITER import encode_s0_runs
from tools.NCDR224_INDEPENDENT_VERIFIER import read
from tools.s4_field_291 import VM,extract
from ncdr_mac.native_container import parts,inflate

def compile_scope(all_edges,chosen,long_nodes,stock,rom):
    include=set(chosen)
    for node in long_nodes:
        include.update(map(tuple,long_nodes[node]['ordered_source_keys']))
    edgekeys=sorted(include)
    incidence=defaultdict(list)
    ords={k:i for i,k in enumerate(edgekeys)}
    for k in edgekeys:
        a,b=all_edges[k]
        require(a!=b)
        incidence[a].append((k,0));incidence[b].append((k,1))
    require({n:len(row) for n,row in incidence.items() if len(row)>4}=={n:r['degree'] for n,r in long_nodes.items()})
    heads={}; xy=[]; s4=b''; offsets={}; masks={}
    for i,(n,entries) in enumerate(sorted(incidence.items())):
        heads[n]=len(xy)
        xy.append((i+100,i*3+120))
        degree=len(entries); mask=sum(side<<i for i,(_,side) in enumerate(entries))
        refs=[ords[k] for k,_ in entries];offsets[n]=len(s4);masks[n]=mask
        words=lambda ns: struct.pack('<'+'H'*len(ns),*ns)
        if degree>4:
            xy.append(xy[-1])
            p,t=stock[degree]
            prefix=bytes((p[0],mask,p[2],p[3]))
            row=prefix+words(refs)+t
            out=VM(rom).run(row)[0]
            require([struct.unpack_from('<I',out,20+4*i)[0]&4095 for i in range(degree)]==refs)
            require([out[18]>>i&1 for i in range(degree)]==[s for _,s in entries])
            s4+=row
        else:
            s4+=bytes((degree|(mask<<4),0))+words(refs+[0]*(4-degree))
    s5=b''.join(struct.pack('<HHBBHHI',0,0,255,255,*[heads[n] for n in all_edges[k]],100+ords[k]) for k in edgekeys)
    sec=[encode_s0_runs([xy]),b'',b'',b'',s4,s5]+[b'']*5
    counts=[len(xy),0,0,0,len(xy),len(edgekeys),0,0,0,0,0]; offset=46; directory=b''
    for s,k in zip(sec,counts,strict=True):
        directory+=struct.pack('<HH',offset,k);offset+=len(s)
    raw=directory+bytes(2)+b''.join(sec)
    decoded=read(raw)
    require(len(decoded['nodes'])==len(heads) and decoded['coordinates']==xy)
    for k,edge in zip(edgekeys,decoded['edges'],strict=True):
        require(edge['ends']==[(False,heads[n]) for n in all_edges[k]])
    bad=bytearray(raw)
    local=next(i for i,k in enumerate(edgekeys) if any(n in long_nodes for n in all_edges[k]))
    at=0 if all_edges[edgekeys[local]][0] in long_nodes else 1
    struct.pack_into('<H',bad,decoded['index'][5][0]+local*14+6+2*at,heads[all_edges[edgekeys[local]][at]]+1)
    try:read(bytes(bad))
    except ValueError as e:require('endpoint domain/head' in str(e))
    else:raise ValueError('continuation accepted as head')
    return dict(scope='Source-key exact incidence, synthetic XY/metrics, donor behavioral bytes; not motorcar permissions, turn encoding or a full parcel container',release='NO_GO',edges=len(edgekeys),restored_in_fixture=len(chosen),heads=len(heads),long=len(long_nodes),native_order_and_side=len(long_nodes),negative_continuation_endpoint=True,bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())

def main():
    # Observe the source-bound plan assembled by the existing planner without changing it.
    import sys as trace
    bound={}
    def observe(frame,event,arg):
        if frame.f_code is slots.run.__code__ and event=='return':bound.update(frame.f_locals)
        return observe
    trace.settrace(observe)
    try: slots.run(*map(Path,sys.argv[1:5]))
    finally:trace.settrace(None)
    stock=Path(sys.argv[5]).read_bytes()
    require(hashlib.sha256(stock).hexdigest()=='73446b326e83b96c4886a4d4406d24135705876616918e9768ae02aa53769e6e')
    _,rows,_,streams=parts(stock); params={}
    for p,i in ((1,283),(3,31)):
        n=read(inflate(streams[p],rows[p][-2]))['nodes'][i]
        params[len(n['refs'])]=(n['prefix'],n['suffix'])
    print(json.dumps(compile_scope(bound['all_edges'],bound['chosen'],bound['plan'],params,extract(Path(sys.argv[6]))),sort_keys=True,indent=2))
if __name__=='__main__':main()
