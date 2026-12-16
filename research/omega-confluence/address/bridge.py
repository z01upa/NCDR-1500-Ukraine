"""Bounded research compiler for multi-parcel street labels, never a navigation build."""
import argparse,json,os,struct,zlib
from pathlib import Path
from decimal import Decimal
from xml.etree import ElementTree as ET
from collections import Counter
from city_prefix import check,need,verify,FILES,source,emit
from ncdr_mac.native_container import parts,inflate,sha
from tools.ncdr231_link.NCDR231_LINK_VERIFY import verify as verify_base
from tools.NCDR224_INDEPENDENT_VERIFIER import read
from address_resources import validate
from address_wrappers import wrap
from address_compiler import logical
import rd_cty_compiler as roads
NAME='Address.NON_DRIVABLE_FIXTURE.mp0lab'
def prepare(xml,summary,base,spec,translations,*,approved_plan=None):
    meta=summary['source']
    need(sha(xml)==meta['source_sha256'] and sha(base)==summary['artifact']['sha256'],'wrong source/MP0 revision')
    geom=verify_base(base)
    cities=source(spec)
    need(len(cities)==1 and cities[0]['id']==0,'one city ordinal zero profile required')
    c=cities[0];names={r['label']:r['id'] for r in c['roads']}
    need(list(names.values())==list(range(len(names))),'one label per IOF/RD ordinal required')
    if approved_plan is None:
        need(set(names)==set(translations.values()) and len(names)==len(translations),'one label per source street required')
    else:
        need(not approved_plan['unresolved'] and translations is None,'unresolved aliases or conflicting translations')
        assigned=approved_plan['key_by_way']
        need(set(names)==set(assigned.values()),'approved labels and RD disagree')
        expected={int(r[0]) for r in meta['retained_way_segment_node_ids']}
        need(set(approved_plan['original_name_by_way'])==expected,'incomplete alias scope')
    root=ET.fromstring(xml)
    nodes={int(n.get('id')):tuple(round(Decimal(n.get(k))*100000) for k in ('lon','lat')) for n in root.findall('node')}
    ways={int(w.get('id')):w for w in root.findall('way')}
    bound={};all_edges=set()
    for w,i,a,b in meta['retained_way_segment_node_ids']:
        way=ways[w]; refs=[int(n.get('ref')) for n in way.findall('nd')]
        need(i>=0 and sorted(refs[i:i+2])==sorted([a,b]),'bad segment ID')
        edge=tuple(sorted([nodes[a],nodes[b]]))
        need(edge not in all_edges,'ambiguous source pair')
        all_edges.add(edge)
        tags={t.get('k'):t.get('v') for t in way.findall('tag')}
        if approved_plan is not None:
            need(tags.get('name')==approved_plan['original_name_by_way'][w],'approved original name changed')
            label=assigned.get(w)
            need(bool(label)==bool(tags.get('name')),'incomplete approved name binding')
        else:
            label=translations.get(tags.get('name'))
        if label:
            need(tags.get('highway') and way.get('version'),'missing road version or type')
            bound[edge]=(names[label],w,i,int(way.get('version')))
    need(all_edges==set(geom['logical_edges']),'source geometry and MP0 disagree')
    need({r[0] for r in bound.values()}==set(names.values()),'requested street absent')
    rr=[]
    for text,rid in names.items():
        anchor=min(e[0] for e,row in bound.items() if row[0]==rid)
        rr.append(dict(road_id=rid,city_id=0,name=text,anchor=list(anchor)))
    x,y=zip(*(p for e in all_edges for p in e))
    return bound,dict(city=dict(city_id=0,name=c['label'],bounds=[min(x),min(y),max(x),max(y)]),roads=rr)
def matches(g,bound):
    for idx,e in enumerate(g['edges']):
        key=tuple(sorted(g['secondary' if f else 'coordinates'][i] for f,i in e['ends']))
        if key in bound:yield idx,bound[key]
def build(base,spec,bound,desc):
    data=emit(spec)
    iof=bytearray();il=bytearray()
    for rec in desc['roads']:
        iof+=struct.pack('<IH',94+len(il),1)
        il+=struct.pack('<I7x',rec['road_id'])+rec['name'].encode('ascii')+b'\0'
    n=len(desc['roads'])
    data.update(IOF=wrap(logical(21,n,iof)),IL=wrap(logical(20,n,il)))
    rd,cty=roads.encode(desc).values()
    data.update(RD=rd,CTY=cty)
    header,rows,trailer,streams=parts(base)
    cursor=114+28*len(rows);table=bytearray();tail=bytearray()
    for row,s in zip(rows,streams,strict=True):
        raw=inflate(s,row[5]);g=read(raw)
        refs=list(matches(g,bound))
        extra=b''.join(struct.pack('<HBII',eid,0,v[0],0) for eid,v in refs)
        need(len(raw)+len(extra)<=65535 and g['index'][8]==(len(raw),0),'unsupported parcel')
        p=bytearray(raw)+extra
        struct.pack_into('<H',p,34,len(refs))
        for off in (36,40):struct.pack_into('<H',p,off,len(p))
        stream=zlib.compress(p,9)
        table+=struct.pack('<4iIHH',*row[:4],cursor,len(p),len(stream))
        tail+=stream;cursor+=len(stream)
    data[NAME]=header+table+trailer+tail
    return data
def audit(data,base,spec,bound,desc,native,decode):
    need(set(data)==set(FILES)|{'RD','CTY','IOF','IL',NAME},'expected nine files')
    addresses=verify({k:data[k] for k in FILES},spec,decode)
    need(native['base_revision']==addresses['revision_sha256'],'address replay revision mismatch')
    seen=set()
    for case in native['cases']:
        q=case['query'];r=q['road'];c=q['city']
        need(q['input_sha256']=={k:sha(data[k]) for k in FILES},'wrong resource in native receipt')
        need(c['city_id']==0 and c['name']==desc['city']['name'],'city mismatch')
        need(0<=r['road_id']<len(desc['roads']) and r['road_id']==r['logical_row'] and desc['roads'][r['road_id']]['name']==r['name'],'RL mismatch')
        seen.add(r['road_id'])
    n=len(desc['roads']);need(seen==set(range(n)),'missing native road receipt')
    rl,iof,il=[check.logical(data[k],decode,k,kind,False)[0] for k,kind in [('RL',21),('IOF',21),('IL',20)]]
    cty=decode(data['CTY'],max_file_bytes=131072,max_logical_bytes=3072)[1]
    rd=data['RD']
    for raw,kind,total,width in [(cty,3,1,178),(rd,4,n,60)]:
        need(raw[:84]==bytes(48)+b'OMEGA-SYNTHETIC'.ljust(36,b'\0') and struct.unpack_from('<HII',raw,84)==(kind,total,len(raw)) and len(raw)==94+width*total,'road/city header mismatch')
    need(not any(cty[94:112]) and list(struct.unpack_from('<4i',cty,112))==desc['city']['bounds'] and cty[128:]==desc['city']['name'].encode().ljust(144,b'\0'),'CTY mismatch')
    for i,r in enumerate(desc['roads']):
        label=r['name'].encode()
        a=rd[94+i*60:154+i*60]
        need(not any(a[:8]+a[16:24]) and list(struct.unpack_from('<ii',a,8))==r['anchor'] and a[24:]==label.ljust(36,b'\0'),'RD mismatch')
        off,m=struct.unpack_from('<IH',iof,94+6*i)
        need(m==1 and int.from_bytes(il[off:off+4],'little')==i and not any(il[off+4:off+11]) and il[off+11:].split(b'\0',1)[0]==label,'IL name group mismatch')
    h,rows,t,streams=parts(base)
    h2,rows2,t2,streams2=parts(data[NAME])
    need((h,t)==(h2,t2) and len(rows)==len(rows2),'catalog mismatch')
    refs=[];edges=set();maxraw=0
    for j,(r,r2,s,s2) in enumerate(zip(rows,rows2,streams,streams2,strict=True)):
        p=read(inflate(s,r[5]));raw=inflate(s2,r2[5]);g=read(raw);maxraw=max(maxraw,len(raw))
        need(r[:4]==r2[:4] and all((p['sections'][k],p['index'][k][1])==(g['sections'][k],g['index'][k][1]) for k in range(11) if k!=8),'non-S8 mutation')
        v=validate(rl,iof,il,raw)
        expected=dict(matches(p,bound))
        need(len(expected)==len(v['bridges']),'wrong S8 count')
        for link,rec in zip(v['bridges'],struct.iter_unpack('<HBII',g['sections'][8]),strict=True):
            eid,field,rid,more=rec
            need(eid in expected and field==more==0 and link['rl_rows']==[rid] and link['il_span']==(rid,rid+1),'wrong physical reference')
            actual,w,i,ver=expected.pop(eid)
            need(actual==rid,'wrong source road')
            refs.append([j,eid,rid,w,i,ver]);edges.add((w,i))
    need(len(edges)==len(bound),'missing referenced segment')
    hashes={k:sha(v) for k,v in data.items()}
    return dict(revision=sha(check.canonical(hashes)),hashes=hashes,base_mp0=sha(base),address_only_native_revision=addresses['revision_sha256'],scope='HOST_JOIN_ONLY_OEM_READ_CT_CL_RT_RL_ONLY',attribution='© OpenStreetMap contributors, ODbL 1.0',road_index=desc,physical_S8=len(refs),logical_named_segments=len(edges),by_road=dict(Counter(v[0] for v in bound.values())),max_payload=maxraw,columns='parcel,edge,local_road_row,OSM_way,segment,version',rows=refs,registered=False,house_number_supported=False,route=False,release='BLOCKED')
def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('mode',choices=('build','verify'))
    for k in ('xml','geometry_report','base','spec','labels','native','out'):ap.add_argument(k,type=Path)
    a=ap.parse_args()
    need(a.out.name.endswith('.LAB_ONLY'),'require .LAB_ONLY output')
    spec,labels,native,summary=[check.preload(p.read_bytes()) for p in (a.spec,a.labels,a.native,a.geometry_report)]
    xml=a.xml.read_bytes();base=a.base.read_bytes()
    bound,desc=prepare(xml,summary,base,spec,labels)
    decode=check.load_zip_reader(Path(os.environ['NCDR_ZIP_READER']))
    if a.mode=='build':
        data=build(base,spec,bound,desc)
        audit(data,base,spec,bound,desc,native,decode)
        a.out.mkdir()
        for k,v in data.items():(a.out/k).write_bytes(v)
    need(not a.out.is_symlink(),'symlink output')
    data={f.name:check.regular_read(a.out.absolute(),Path(f.name)) for f in a.out.iterdir()}
    result=audit(data,base,spec,bound,desc,native,decode)
    result['source_sha256']=sha(xml)
    print(json.dumps(result,indent=2,sort_keys=True))
if __name__=='__main__':main()
