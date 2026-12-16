"""Lab-only bridge: hash-pinned public library nodes into a detached PDX."""
import argparse,json,struct,unicodedata
from decimal import Decimal
from hashlib import sha256
from pathlib import Path
from collections import Counter
import xml.etree.ElementTree as ET
from atlas_region import label
from pdx_be_writer import emit,PROFILE
from pdx_inspect import inflate,inspect,CAT,INDEX,FIELDS,string,row

def digest(path):
    with path.open('rb') as f:
        import hashlib
        return hashlib.file_digest(f,'sha256').hexdigest()

# Atlas supplies the established Ukrainian letter mapping. POI-specific
# punctuation is an explicit separator policy, never an abbreviation.
POI_PUNCT = str.maketrans({c:' ' for c in '.,:;()/«»„“”"_–—-&'})
POI_NUMERO = str.maketrans({'№':' NO '})

def poi_label(raw):
    if not raw or not raw.strip():
        raise ValueError('missing')
    if any(unicodedata.category(c).startswith('C') for c in raw):
        raise ValueError('control')
    text=unicodedata.normalize('NFC',raw).translate(POI_NUMERO).translate(POI_PUNCT)
    try:
        return label(text,road=False)
    except ValueError as exc:
        msg=str(exc)
        if msg.startswith('invalid or long label: '):
            tentative=msg.removeprefix('invalid or long label: ')
            raise ValueError('over_35' if len(tentative)>35 else 'empty') from None
        raise ValueError('unsupported') from None

def choose(tags):
    failures=[]
    for value in dict.fromkeys(tags.get(k) for k in ('name:en','name:uk','name')):
        try:
            return poi_label(value)
        except ValueError as exc:
            failures.append(str(exc))
    raise ValueError(next((x for x in failures if x!='missing'),'missing'))

def make(source,source_hash,mp0,out):
    if digest(source)!=source_hash:raise ValueError('wrong source hash')
    graph=digest(mp0)
    if graph!='947b2d1b1980a148ae22bebbc409b17eec6ec18dc5329720d171a8e58da2c3c2':
        raise ValueError('wrong city revision')
    bounds=struct.unpack_from('<4i',mp0.read_bytes(),94)
    xmin,ymin,xmax,ymax=bounds
    positions = {}; seen=set(); c=Counter()
    for _,n in ET.iterparse(source,events=('end',)):
        if n.tag=='node':
            tags={t.get('k'):t.get('v') for t in n if t.tag=='tag'}
            if tags.get('amenity')=='library':
                c['public_library_nodes_seen']+=1
                if tags.get('access') in ('private','no') or tags.get('military'):
                    c['excluded_access_or_military']+=1
                else:
                    raw=tags.get('name:en') or tags.get('name') or ''
                    x,y=(round(Decimal(n.attrib[k])*100000) for k in ('lon','lat'))
                    old=' '.join(unicodedata.normalize('NFKD',raw).encode('ascii','ignore').decode('ascii').split())
                    if not old or len(old)>35:
                        c['old_excluded_missing' if not raw else 'old_excluded_length' if old else 'old_excluded_empty_after_ascii']+=1
                    try:
                        name=choose(tags)
                    except ValueError as exc:
                        c['rejected_'+str(exc)]+=1
                        n.clear()
                        continue
                    if not old or len(old)>35:
                        c['recovered_from_old_exclusion']+=1
                    if not name or len(name.encode('ascii'))>35:
                        c['rejected_missing' if not name else 'rejected_over_35_bytes']+=1
                    elif not (xmin<=x<=xmax and ymin<=y<=ymax):
                        c['excluded_outside_mp0_bounds']+=1
                    else:
                        k=name,x,y
                        if k in seen: c['duplicate']+=1
                        else:
                            seen.add(k)
                            positions[n.get('id')]=dict(name=name,address='',house_raw=0,city_key=0,
                                city='KHARKIV',phone='',x=x,y=y,opaque_tail=[0,0,0])
            n.clear()
        elif n.tag not in ('tag','nd','member'): n.clear()
    if not positions:raise ValueError('no supported source rows')
    doc=dict(profile=PROFILE,dataset='KHK.LAB.PDX',format_32='LAB',format_64='LAB',bounds=list(bounds),
             word56=0,categories=[dict(id=8231,label='LAB LIBRARY',grid_step=[20000,15000],mode=2,
                                    points=list(positions.values()))])
    raw=emit(doc)
    if raw!=emit(doc):raise ValueError('nondeterministic build')
    data,_=inflate(raw); summary=inspect(data); h=FIELDS.unpack_from(data,94)
    rows_expected=Counter((v['name'].encode(),v['x'],v['y'],v['city_key']) for v in positions.values())
    for si,payload,end in [(h[9],h[11],h[13]),(h[13],h[15],len(data))]:
        actual=Counter()
        for _,cnt,off in INDEX.iter_unpack(data[si:payload]):
            p=payload+off
            for _ in range(cnt):
                r,p=row(data,p,end); actual[r.name,r.x,r.y,r.city_key]+=1
        if actual!=rows_expected:raise ValueError('source fidelity readback')
    for table in ('primary','secondary'):
        if any(summary[table].get(x,0) for x in ('key_mismatches','outside_envelope','unmatched_primary_rows',
                     'category_declared_count_diff','key_order_nonincreasing')):raise ValueError('directory readback')
    if not out.name.endswith('.NON_DRIVABLE.pdxlab') or out.parent.resolve()==mp0.parent.resolve():
        raise ValueError('detached lab output required')
    with out.open('xb') as f:f.write(raw)
    return dict(source_sha256=source_hash,mp0_sha256=graph,pdx_sha256=digest(out),count=len(positions),
        input_counts=dict(c),bounds_scope='MP0 envelope, not city polygon',data_quality='historical snapshot only',
        status='LAB_ONLY',native_accepted=False,coverage_confirmed=False,city_key_and_category_not_native=True,
        source_attribution='© OpenStreetMap contributors, ODbL')

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('source',type=Path)
    p.add_argument('mp0',type=Path)
    p.add_argument('out',type=Path)
    a=p.parse_args()
    print(json.dumps(make(a.source,'b7cc34aca3cc7f7f492cc0b4d2fc19a65c8cf21b03387c9c36a8ee14501c9a52',a.mp0,a.out),indent=2))
