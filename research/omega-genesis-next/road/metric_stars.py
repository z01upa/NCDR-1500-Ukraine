"""Detached laboratory parcel with real source IDs, coordinates and S5 length operands.
No turn/access generation. Never emit a disc or alter the city MP0.
"""
import csv,io,hashlib,json,struct,sys
from pathlib import Path
from collections import Counter,defaultdict
from decimal import Decimal
from tools.NCDR224_NATIVE_PARCEL_WRITER import encode_s0_runs
from tools.NCDR224_INDEPENDENT_VERIFIER import read
from ncdr_mac.native_container import parts,inflate
from vincenty import metres
from ncdr234_length_encoder import encode_mm

def require(ok):
    if not ok: raise ValueError('scope or binding mismatch')

def checked(path,sha):
    b=path.read_bytes()
    require(hashlib.sha256(b).hexdigest()==sha)
    return b

def compile_scope(csv_path,stock,lab):
    mp0='947b2d1b1980a148ae22bebbc409b17eec6ec18dc5329720d171a8e58da2c3c2'
    checked(lab/'candidate.NON_DRIVABLE.mp0lab',mp0)
    ledger=json.loads(checked(lab/'migrated-ledger.private.json','7fec075f3cec1d035cf6341d3a801c9373d79d7538565d1b0e521398da926706'))
    require(ledger['candidate_sha256']==mp0)
    graph={};bound={}
    for w,i,_,u,v,x,y,*_ in ledger['physical_binding']['private_occurrence_rows']:
        graph[w,i]=(u,v)
        for n,key in ((u,x),(v,y)): require(bound.setdefault(n,key)==key)
    raw=checked(csv_path,'35ebf603bf9b1e25fa0c0e5491676f0606a37280f10d6d66479d048cf5479c19')
    pts={};added={};degrees={}
    for r in csv.DictReader(io.StringIO(raw.decode('utf-8-sig'))):
        if not r['reason_code'].endswith('degree_above_4'):continue
        k=int(r['way_id']),int(r['segment_index_0'])
        require(k not in graph and k not in added)
        added[k]=tuple(int(r['node_'+side]) for side in 'ab')
        for side,n in zip('ab',added[k]):
            point=tuple(Decimal(r[d+'_'+side]) for d in ('lon','lat'))
            require(pts.setdefault(n,point)==point)
            degrees[n]=int(r['source_degree_'+side])
    stockdata=checked(stock,'73446b326e83b96c4886a4d4406d24135705876616918e9768ae02aa53769e6e')
    _,rows,_,streams=parts(stockdata)
    templates={}
    for p,j in ((1,283),(3,31)):
        row=read(inflate(streams[p],rows[p][-2]))['nodes'][j]
        templates[len(row['refs'])]=(row['prefix'],row['suffix'])
    keys=sorted(added)
    inc=defaultdict(list)
    for ix,k in enumerate(keys):
        for side,n in enumerate(added[k]):inc[n].append((ix,side))
    xy=[];s4=bytearray();heads={};lengths=[]
    for n in sorted(pts,key=lambda n:(pts[n],n)):
        entries=inc[n];d=len(entries);heads[n]=len(xy)
        xy.append(tuple(round(a*100000) for a in pts[n]))
        mask=sum(side<<i for i,(_,side) in enumerate(entries))
        refs=[i for i,_ in entries]
        if d>4:
            require(d==degrees[n] and n not in bound)
            xy.append(xy[-1])
            prefix,tail=templates[d]
            s4+=prefix[:1]+bytes([mask])+prefix[2:]+struct.pack('<'+'H'*d,*refs)+tail
        else:
            s4+=struct.pack('<BB4H',d|(mask<<4),0,*refs,*([0]*(4-d)))
    s5=bytearray()
    for k in keys:
        a,b=added[k];mm=round(1000*metres(pts[a],pts[b]));word=encode_mm(mm)
        require(word>0 and word==(mm*3937+600000)//1200000)
        lengths.append(mm)
        s5+=struct.pack('<HHBBHHI',0,0,255,255,heads[a],heads[b],word)
    runs=[]
    for x,y in xy:
        if not runs or not -32768<=y-runs[-1][-1][1]<=32767:runs.append([])
        runs[-1].append((x,y))
    sections=[encode_s0_runs(runs),b'',b'',b'',s4,s5]+[b'']*5
    counts=[len(xy),0,0,0,len(xy),len(keys)]+[0]*5
    header=bytearray();offset=46
    for section,c in zip(sections,counts,strict=True):
        header+=struct.pack('<HH',offset,c);offset+=len(section)
    parcel=bytes(header)+bytes(2)+b''.join(sections)
    def verify(data):
        result=read(data)
        require(result['coordinates']==xy and set(result['nodes'])==set(heads.values()))
        for n,i in heads.items():
            node=result['nodes'][i];p=node['prefix']
            mask=p[1] if len(node['refs'])>4 else p[0]>>4
            require([(ref,mask>>j&1) for j,ref in enumerate(node['refs'])]==inc[n])
        for i,e in enumerate(result['edges']):
            require(e['ends']==[(False,heads[n]) for n in added[keys[i]]])
            require(e['length_word']==(lengths[i]*3937+600000)//1200000)
        return result
    result=verify(parcel)
    tests=Counter()
    for i,k in enumerate(keys):
        for side,n in enumerate(added[k]):
            if len(inc[n])<=4:continue
            bad=bytearray(parcel)
            struct.pack_into('<H',bad,result['index'][5][0]+14*i+6+2*side,heads[n]+1)
            try:verify(bytes(bad))
            except ValueError:tests['continuation']+=1
            else:raise ValueError('continuation accepted')
        bad=bytearray(parcel);bad[result['index'][5][0]+14*i+10]^=1
        try:verify(bytes(bad))
        except ValueError:tests['length']+=1
        else:raise ValueError('length change accepted')
    return dict(status='DETACHED_STRUCTURAL_ONLY_NO_GO',base=mp0,added_to_city=0,
                edges=len(keys),nodes=len(pts),existing_boundary_nodes=len(pts.keys()&bound.keys()),
                added_nodes=len(pts.keys()-bound.keys()),degree_histogram=dict(Counter(map(len,inc.values()))),
                sum_mm=sum(lengths),min_mm=min(lengths),max_mm=max(lengths),rejected=dict(tests),
                parcel_bytes=len(parcel),parcel_sha256=hashlib.sha256(parcel).hexdigest())
if __name__=='__main__':print(json.dumps(compile_scope(*map(Path,sys.argv[1:])),indent=2))
