"""Read the verified nine-resource ZIP and export an offline city audit, not a route map."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from struct import unpack_from
import sys
from zipfile import BadZipFile,ZipFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(HERE),str(HERE.parent/'factory'),str(ROOT/'evidence/omega-genesis/pdx_reader'),str(ROOT)]
from offline_view import extract,MARKER
from pdx_inspect import CAT,FIELDS,INDEX,inflate,inspect,row,string
from tools.ncdr231_link.NCDR231_LINK_VERIFY import verify

PIN='21acf686631f7f1a94b332c74da813625069d4779eacfb085b0770f194f86819'
FILES={
    'mp0':'Roads.NON_DRIVABLE.mp0lab','fea':'Roads.NON_DRIVABLE.fealab',
    'rd':'Search.NON_DRIVABLE.rdlogical','cty':'Place.NON_DRIVABLE.ctylogical',
    'pdx':'Places.NON_DRIVABLE.pdxlab',
}
EXPECTED_COUNTS={5540:21,8060:2,8231:2,8410:9}

def digest(raw):
    return sha256(raw).hexdigest()

def get_files(path):
    with ZipFile(path) as z:
        items=z.infolist()
        members={i.filename:i for i in items}
        if len(items)!=len(members):
            raise ValueError('duplicate ZIP member')
        def read(name,limit):
            entry=members['LAB/'+name]
            if not 0<entry.file_size<=limit:
                raise ValueError('unexpected ZIP extent')
            return z.read(entry)
        receipt=read('CITY-TRANSACTION.json',20000)
        if digest(receipt)!=PIN:
            raise ValueError('unverified transaction')
        pins=json.loads(receipt)['outputs']
        raw={k:read(n,2_000_000) for k,n in FILES.items()}
        if any(digest(raw[k])!=pins[n] for k,n in FILES.items()):
            raise ValueError('unverified resource')
    return raw

def read_names(rd,cty):
    if (unpack_from('<HII',cty,84)!=(3,1,272) or len(cty)!=272 or rd[:84]!=cty[:84]
            or unpack_from('<HII',rd,84)!=(4,2548,len(rd)) or len(rd)!=94+2548*60):
        raise ValueError('unexpected logical index extent')
    city=cty[128:164].split(b'\0',1)[0].decode('ascii')
    streets=[]
    for i in range(2548):
        r=rd[94+60*i:154+60*i]
        x,y,w,h=unpack_from('<4i',r,8)
        name=r[24:].split(b'\0',1)[0].decode('ascii')
        if any(r[:8]) or min(w,h)<0 or not (w or h) or not name:
            raise ValueError('unsupported RD record')
        streets.append([i,name,x,y,w,h])
    if city!='KHARKIV' or len({r[1] for r in streets})!=2548:
        raise ValueError('unexpected name catalogue')
    return city,streets

def read_poi(raw,city):
    d,_=inflate(raw)
    inspect(d)
    h=FIELDS.unpack_from(d,94)
    i1,base,end=h[9],h[11],h[13]
    ix=list(INDEX.iter_unpack(d[i1:base]))
    p=h[7]
    points=[]
    for _ in range(h[6]):
        label,p=string(d,p,i1)
        cat=CAT.unpack_from(d,p)
        p+=CAT.size
        for j in range(cat[3]//12,cat[3]//12+cat[2]):
            _,n,off=ix[j]
            pos=base+off
            limit=base+ix[j+1][2] if j+1<len(ix) else end
            for _ in range(n):
                r,pos=row(d,pos,limit)
                if r.city_key!=0 or r.city.decode('ascii')!=city:
                    raise ValueError('POI/CTY mismatch')
                points.append([r.name.decode('ascii'),r.x,r.y,cat[0],label.decode('ascii')])
            if pos!=limit:
                raise ValueError('primary bucket extent')
    if p!=i1 or Counter(x[3] for x in points)!=EXPECTED_COUNTS:
        raise ValueError('unexpected primary POI catalogue')
    return points

def key(line):
    if len(line)!=4:
        raise ValueError('two-point geometry required')
    a,b=tuple(line[:2]),tuple(line[2:])
    return (*min(a,b),*max(a,b))

def unmatched(lines,budget):
    left=budget.copy()
    result=[]
    for i,line in enumerate(lines):
        k=key(line)
        if left[k]:
            left[k]-=1
        else:
            result.append(i)
    return result

def compare(mp,fea):
    a=Counter(map(key,mp))
    b=Counter(map(key,fea))
    return {'shared':sum((a&b).values()),'mpOnly':unmatched(mp,b),'feaOnly':unmatched(fea,a)}

def export(source,out,*,enrich=None):
    raw=get_files(source)
    d=extract(raw['fea'])
    mp=verify(raw['mp0'],lab_long_s4=True,lab_coincident_s0=True)
    lines=[[v for point in edge for v in point] for edge in mp['logical_edges']]
    if len(lines)!=109820:
        raise ValueError('unexpected MP0 edge inventory')
    city,streets=read_names(raw['rd'],raw['cty'])
    pois=read_poi(raw['pdx'],city)
    checks=[compare(lines,layer) for layer in d['levels']]
    d.update(schema='omega-offline-city-preview-2',mp=lines,city=city,streets=streets,pois=pois,comparison=checks)
    extra={} if enrich is None else enrich(raw,streets,d)
    text=(HERE/'offline_view.template.html').read_text(encoding='utf-8')
    if text.count(MARKER)!=1 or out.suffix.lower()!='.html':
        raise ValueError('expected a new HTML output')
    payload=json.dumps(d,separators=(',',':')).replace('<','\\u003c')
    with out.open('x',encoding='utf-8',newline='\n') as f:
        f.write(text.replace(MARKER,payload))
    return {'release':'NO_GO','city':city,'street_labels':len(streets),'primary_poi':len(pois),
            'logical_mp0_edges':len(lines),'geometry':[
                {'level':i,'shared':x['shared'],'mp0_only':len(x['mpOnly']),'fea_only':len(x['feaOnly'])}
                for i,x in enumerate(checks)],'receipt_sha256':PIN,
            'resource_sha256':{k:digest(v) for k,v in raw.items()},**extra}

if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('source',type=Path)
    ap.add_argument('output',type=Path)
    a=ap.parse_args()
    try:
        print(json.dumps(export(a.source,a.output),sort_keys=True,indent=2))
    except (BadZipFile,OSError,ValueError,KeyError) as e:
        ap.exit(2,f'NO_GO: {e}\n')
