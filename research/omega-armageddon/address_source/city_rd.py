"""Build graph-bound author-lab RD; no old resource bytes or native claims."""
import argparse,json,sys
from decimal import Decimal
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from struct import pack,unpack_from
from xml.etree import ElementTree as ET
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT),str(ROOT/'factory')]
from address_joint.verify import blocks
from tools.NCDR224_INDEPENDENT_VERIFIER import read

def digest(b): return sha256(b).hexdigest()
def canon(obj): return json.dumps(obj,ensure_ascii=True,sort_keys=True,separators=(',',':')).encode()
def unique(pairs):
    out=dict(pairs)
    if len(out)!=len(pairs): raise ValueError('duplicate JSON identity')
    return out

def need(yes,message):
    if not yes: raise ValueError(message)

def plan(source,mp0,cty,index,crosswalk,pins,*,on_geometry=None):
    inputs=dict(source=source,mp0=mp0,cty=cty,index=index,crosswalk=crosswalk)
    need({k:digest(v) for k,v in inputs.items()}==pins,'wrong independent RD input pins')
    need(len(cty)==272 and cty[:8]==b'SIEMENS\0' and not any(cty[8:84])
         and unpack_from('<HII',cty,84)==(3,1,272) and cty[128:164].split(b'\0',1)[0]==b'KHARKIV'
         and not any(cty[94:128]+cty[135:]),'not fresh authored lab CTY')
    need(mp0[:18]==b'(*$SIEMENS&^)NO_GO','not detached MP0')
    reviewed=json.loads(index,object_pairs_hook=unique)['index']
    ledger=json.loads(crosswalk,object_pairs_hook=unique)
    summary,rows=ledger['summary'],ledger['records']
    need(summary['schema']=='mp0-physical-crosswalk-v1' and summary['source_sha256']==pins['source']
         and summary['mp0_sha256']==pins['mp0'] and summary['logical_edges']==len(rows)
         and summary['records_sha256']==digest(canon(rows)) and summary['release']=='NO_GO'
         and summary['address_inference'] is False,'wrong crosswalk revision or scope')
    occurrence={(r[0],r[1]):r for r in rows}
    need(len(occurrence)==len(rows),'duplicate source occurrence in crosswalk')
    admitted={}
    for ordinal,key in enumerate(sorted(reviewed)):
        name=key.encode('ascii')
        need(1<=len(name)<=35 and all(32<=x<127 for x in name),'outside reviewed ASCII key domain')
        shard,prior_ordinal,claims=reviewed[key]
        need(type(shard) is str and shard.isdecimal() and type(prior_ordinal) is int and prior_ordinal>=0
             and len(claims)==1,'unreviewed source shard or alias')
        for literal,entries in claims.items():
            need(entries,'unbound street key')
            for w,i,version in entries:
                need(type(w) is int and w>0 and type(i) is int and i>=0 and type(version) is int and version>0
                     and (w,i) not in admitted and (w,i) in occurrence,'missing or duplicate reviewed source street occurrence')
                admitted[w,i]=ordinal,literal,version,occurrence[w,i]
    want_ways={w for w,_ in admitted}
    want_nodes={n for _,_,_,r in admitted.values() for n in r[2:4]}
    ways,nodes={},{}
    parser=iter(ET.iterparse(BytesIO(source),events=('start','end')))
    _,root=next(parser)
    need(root.tag=='osm','expected pinned OSM')
    for event,el in parser:
        if event!='end' or el.tag not in ('node','way','relation'): continue
        oid=int(el.attrib['id'])
        if el.tag=='node' and oid in want_nodes:
            need(oid not in nodes,'duplicate source node')
            nodes[oid]=tuple(round(Decimal(el.attrib[k])*100000) for k in ('lon','lat'))
        elif el.tag=='way' and oid in want_ways:
            names=[t.attrib['v'] for t in el.findall('tag') if t.attrib['k']=='name']
            need(oid not in ways and len(names)==1,'ambiguous source name')
            ways[oid]=int(el.attrib['version']),names[0],[int(nd.attrib['ref']) for nd in el.findall('nd')]
        root.remove(el)
    need(set(ways)==want_ways and set(nodes)==want_nodes,'missing source node or way')
    graphs=[read(blob) for blob in blocks(mp0)]
    coords={}
    for p,g in enumerate(graphs):
        for slot in g['nodes']:
            coords.setdefault(tuple(g['coordinates'][slot]),[]).append((p,slot))
    holdings=[set() for _ in reviewed]
    claimed_s5=set()
    for (w,i),(ordinal,literal,rev,record) in admitted.items():
        _,_,a,b,forward,u,v,copies=record
        actual_version,actual_name,refs=ways[w]
        need(rev==actual_version and literal==actual_name and refs[i:i+2]==[a,b]
             and type(forward) is bool and a!=b,'OSM name, version or endpoint drift')
        oriented=(nodes[a],nodes[b]) if forward else (nodes[b],nodes[a])
        heads=tuple(map(tuple,(u,v)))
        for (p,s),xy in zip(heads,oriented,strict=True):
            need(0<=p<len(graphs) and s in graphs[p]['nodes'] and tuple(graphs[p]['coordinates'][s])==xy,
                 'head key not a geometry match')
        owners={p for p,_ in heads}
        need(len(copies)==len(owners) and {c[0] for c in copies}==owners,'missing or duplicate physical copy')
        for p,j,*ends in copies:
            need(0<=j<len(graphs[p]['edges']) and (p,j) not in claimed_s5,'invalid shared S5 identity')
            g=graphs[p]
            actual=g['edges'][j]['ends']
            need(list(map(tuple,ends))==list(map(tuple,actual)),'stale physical S5 slot contents')
            targets=[]
            for foreign,s in actual:
                if foreign:
                    candidates=coords[tuple(g['secondary'][s])]
                    need(len(candidates)==1 and candidates[0][0]!=p,'ambiguous S2 foreign head')
                    targets.append(candidates[0])
                else:
                    need(s in g['nodes'],'S4 continuation is not a head')
                    targets.append((p,s))
            need(tuple(targets)==heads,'physical head identity differs')
            claimed_s5.add((p,j))
        holdings[ordinal].update(oriented)
        if on_geometry is not None:
            on_geometry(ordinal,literal,oriented)
    result=[]
    for key,xy in zip(sorted(reviewed),holdings,strict=True):
        need(len(xy)>=2,'street bounds lack distinct endpoints')
        x,y=min(x for x,_ in xy),min(y for _,y in xy)
        result.append((key.encode('ascii'),(x,y,max(a for a,_ in xy)-x,max(b for _,b in xy)-y)))
    return result,len(admitted),len(claimed_s5)

def verify(rd,cty,rows):
    number=lambda b,signed=False:int.from_bytes(b,'little',signed=signed)
    need(len(rd)==94+60*len(rows) and rd[:84]==cty[:84] and number(rd[84:86])==4
         and number(rd[86:90])==len(rows) and number(rd[90:94])==len(rd),'RD invalid header')
    for i,(label,rect) in enumerate(rows):
        start=94+60*i
        record=rd[start:start+60]
        need(not any(record[:8]) and record[24:]==label.ljust(36,b'\0')
             and tuple(number(record[j:j+4],True) for j in (8,12,16,20))==rect,
             'RD independent name, city, reserved bytes or bounds mismatch')

def rebuild(source,mp0,cty,index,crosswalk,pins,raw=None):
    rows,n,physical=plan(source,mp0,cty,index,crosswalk,pins)
    if raw is None:
        raw=cty[:84]+pack('<HII',4,len(rows),94+60*len(rows))+b''.join(
            bytes(8)+pack('<4i',*xy)+label.ljust(36,b'\0') for label,xy in rows)
    verify(raw,cty,rows)
    return raw,dict(source_sha256=pins['source'],mp0_sha256=pins['mp0'],cty_sha256=pins['cty'],
                    rd_sha256=digest(raw),index_sha256=pins['index'],crosswalk_sha256=pins['crosswalk'],
                    rd_keys=len(rows),source_segments=n,physical_s5=physical,
                    native_accepted=False,release='NO_GO')

if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    for k in ('source','mp0','cty','index','crosswalk','reviewed_pins','output'):
        cli.add_argument(k,type=Path)
    cli.add_argument('--verify',action='store_true')
    a=cli.parse_args()
    if not a.output.name.endswith('.NON_DRIVABLE.rdlogical'):
        cli.error('output must have .NON_DRIVABLE.rdlogical suffix')
    raw,proof=rebuild(*(getattr(a,k).read_bytes() for k in ('source','mp0','cty','index','crosswalk')),
                      json.loads(a.reviewed_pins.read_bytes(),object_pairs_hook=unique),
                      raw=a.output.read_bytes() if a.verify else None)
    if not a.verify:
        with a.output.open('xb') as out: out.write(raw)
    print(json.dumps(proof,sort_keys=True))
