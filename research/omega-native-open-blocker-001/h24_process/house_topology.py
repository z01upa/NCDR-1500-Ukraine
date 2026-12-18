"""H24 house-source topology only: never emit a house range, edge position or destination."""
import argparse, collections as C, hashlib, json, pathlib, struct, sys, xml.etree.ElementTree as ET
root=pathlib.Path(__file__).resolve().parent.parent
for stage in ('h22_process','h23_process','h21_process'): sys.path.insert(0,str(root/stage))
from dual_search import name_policy, read_polygons
from shapely.geometry import Point, LineString, Polygon
CITY=('KHARKIV','PISOCHYN')
PINS={
 'source':'a1287adb3e052d19b1bcc6b9175062ede088e88b298b107693cd08125edec741',
 'mp0':'87c596e4690b1cbb1a922623670af3bc8cf8ad735078de79a137a233077990b0',
 'rd':'21605885be4415ad67fbcc126093f5b4febbf61fb90433858bff37283f991108',
 'crosswalk':'b5c33848cc1284677ed8aa92a865cf809724907443210173f219526c00eb822f',
 'rd_sidecar':'05a4e8a19fc53ad7abd9feba045fa731966b3579e4957df3b424cdf4906179eb',
 'typed':'fb8288caf7622014e08b8ddb869cf1961db269fa83353eec3860b603ced0177e'}
def need(ok,msg):
    if not ok: raise ValueError(msg)
def sha(blob): return hashlib.sha256(blob).hexdigest()
def canonical(obj): return json.dumps(obj,sort_keys=True,ensure_ascii=True,separators=(',',':')).encode()
def file_sha(path):
    with path.open('rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()
def parse(source, all_ways):
    points={}; node_tags={}; way_data={}; houses=[]; street_relations=[]
    it=iter(ET.iterparse(source,events=('start','end')))
    _,root=next(it)
    for event,e in it:
        if event!='end' or e.tag not in ('node','way','relation'): continue
        typ=e.tag; identity=int(e.attrib['id'])
        tags={t.attrib['k']:t.attrib['v'] for t in e.findall('tag')}
        refs=tuple(int(v.attrib['ref']) for v in e.findall('nd'))
        if typ=='node':
            points[identity]=(float(e.attrib['lon']),float(e.attrib['lat']))
            if 'entrance' in tags or 'barrier' in tags or any(x in tags for x in ('motor_vehicle','motorcar','vehicle','access')):
                node_tags[identity]=tags
        if typ=='way' and (identity in all_ways or (tags.get('highway'),tags.get('service'))==('service','driveway')):
            way_data[identity]=(int(e.attrib['version']),refs,tags)
        if typ=='relation' and tags.get('type') in ('associatedStreet','street'):
            street_relations.append(tuple((m.attrib['type'],int(m.attrib['ref']),m.attrib.get('role','')) for m in e.findall('member')))
        if tags.get('addr:housenumber'): houses.append((typ,identity,tags,refs))
        root.remove(e)
    return points,node_tags,way_data,houses,street_relations
def incidence(index,rd,anchors):
    return {n:sorted(index[(rd,n)]) for n in sorted(set(anchors)) if index.get((rd,n))}
def one_driveway(road_index,driveways,rd,entrances,points,polys,city):
    results=set()
    for entrance in sorted(entrances):
        for w,refs in driveways.get(entrance,()):
            end=refs[-1]
            if road_index.get((rd,end)) and not any(road_index.get((rd,n)) for n in refs[:-1]):
                if all(n in points for n in refs) and polys[city].covers(LineString([points[n] for n in refs])):
                    results.add((entrance,w,end,tuple(road_index[(rd,end)])))
    return sorted(results)
def audit(source,mp0,rd,crosswalk,rd_sidecar,typed,kh,piso):
    paths=dict(source=source,mp0=mp0,rd=rd,crosswalk=crosswalk)
    need(all(file_sha(p)==PINS[k] for k,p in paths.items()),'wrong source/MP0/RD/crosswalk revision')
    d=json.loads(rd_sidecar.read_bytes());m=json.loads(typed.read_bytes())
    need(sha(canonical(d))==PINS['rd_sidecar'] and sha(canonical(m))==PINS['typed'],'wrong authenticated sidecar')
    need(m['graph_sha256']==d['pins']['mp0_sha256']==PINS['mp0'],'bad physical pin')
    polys=read_polygons([kh.read_bytes(),piso.read_bytes()])
    cl=json.loads(crosswalk.read_bytes())
    need(cl['summary']['source_sha256']==PINS['source'] and cl['summary']['mp0_sha256']==PINS['mp0'],'bad crosswalk scope')
    all_ways=C.defaultdict(set)
    for w,o,a,b,*_ in cl['records']: all_ways[w].add((o,a,b))
    points,nt,ways,houses,relations=parse(source,all_ways)
    b=rd.read_bytes();typ,n,size=struct.unpack_from('<HII',b,84)
    need(typ==4 and size==len(b)==94+60*n,'wrong RD framing')
    rdrows=list(struct.iter_unpack('<IIiiii36s',b[94:]))
    keymap={(q[0],q[-1].rstrip(b'\0')):i for i,q in enumerate(rdrows)}
    need(len(keymap)==n,'duplicate RD key')
    physical={}
    for ident,(city,r,refs) in m['records'].items():
        s=tuple(tuple(v) for v in refs)
        need(s and all(v[0]=='S5_EDGE' for v in s),'wrong reference namespace')
        need(s not in physical,'duplicate typed physical set')
        physical[s]=(ident,city,r)
    rd_lit=C.defaultdict(set);road_index=C.defaultdict(list);work={}
    for w,v,o,a,z,city,r,copies in d['records']:
        ver,refs,tags=ways[w]
        need(ver==v and refs[o:o+2]==(a,z),'OSM direction or identity mismatch')
        label=name_policy(tags.get('name',''))
        need(label and keymap.get((city,label[1]))==r,'wrong RD or city')
        s=tuple(sorted(('S5_EDGE',*copy) for copy in copies));ident,mc,mr=physical[s]
        need((mc,mr)==(city,r) and ident not in work,'wrong typed association')
        work[ident]=(w,o,a,z,s);rd_lit[r].add(label[0])
        road_index[(r,a)].append(ident);road_index[(r,z)].append(ident)
    need(len(work)==len(physical),'coverage mismatch')
    for v in road_index.values(): v.sort()
    drv=C.defaultdict(list);connector_count=0
    gdrv=C.defaultdict(set);complete_with_repeats=0;component_receipts=[]
    for w,(version,refs,tags) in ways.items():
        if (tags.get('highway'),tags.get('service'))!=('service','driveway') or len(refs)<2: continue
        if not all((i,a,b) in all_ways[w] for i,(a,b) in enumerate(zip(refs,refs[1:]))): continue
        complete_with_repeats+=1
        for a,b in zip(refs,refs[1:]):
            gdrv[a].add(b);gdrv[b].add(a)
        if len(set(refs))!=len(refs): continue
        connector_count+=1
        drv[refs[0]].append((w,refs));drv[refs[-1]].append((w,refs[::-1]))
    out=[C.Counter() for _ in CITY];keys=C.Counter();direct=[];connectors=[]
    entrance_values={'yes','main','home','staircase','garage'}
    for typ,i,t,refs in houses:
        if typ=='node': g=Point(points[i]);obj=(i,)
        elif typ=='way' and len(refs)>=2 and all(n in points for n in refs):
            xy=[points[n] for n in refs];g=Polygon(xy) if len(refs)>=4 and refs[0]==refs[-1] else LineString(xy);obj=refs
        else: continue
        if not g.is_valid or g.is_empty: continue
        owner=[j for j,p in enumerate(polys) if p.covers(g)]
        if len(owner)!=1: continue
        city=owner[0];policy=name_policy(t.get('addr:street',''))
        if not policy: continue
        lit,k=policy;r=keymap.get((city,k))
        if r is None or rd_lit[r]!={lit}: continue
        label=t['addr:housenumber'].strip()
        if not label: continue
        c=out[city];c['matched_house_objects']+=1;keys[(city,r,label)]+=1
        ent={j for j in obj if nt.get(j,{}).get('entrance') in entrance_values}
        if ent:c['has_explicit_entrance_node']+=1
        for anchor in sorted(ent.intersection(gdrv)):
            seen={anchor:0};queue=C.deque([anchor])
            while queue:
                cur=queue.popleft()
                for adj in sorted(gdrv[cur]):
                    if adj not in seen and polys[city].covers(LineString([points[cur],points[adj]])):
                        seen[adj]=seen[cur]+1;queue.append(adj)
            hits=[(seen[n],len(road_index[(r,n)])) for n in sorted(seen) if road_index.get((r,n))]
            component_receipts.append([city,len(seen),hits])
        contact=incidence(road_index,r,obj)
        if contact:
            c['same_named_road_node_identity']+=1;c['shared_address_node' if typ=='node' else 'shared_footprint_or_way_vertex']+=1
            if set(contact)&ent:c['explicit_entrance_on_same_rd']+=1
            if len(contact)==1 and sum(map(len,contact.values()))==1:c['one_node_one_logical_occurrence_no_side']+=1
            direct.append([city,r,label,typ,i,[(a,[(x,work[x][4]) for x in ids]) for a,ids in contact.items()]])
        links=one_driveway(road_index,drv,r,ent,points,polys,city)
        if links:
            c['objects_with_explicit_driveway_topology']+=1;c['explicit_driveway_paths']+=len(links)
            if len(links)==1 and len(links[0][-1])==1:c['unique_driveway_and_occurrence']+=1
            for a,w,z,ids in links:
                path=ways[w][1];tags=ways[w][2]
                denied={'no','private','destination','customers','permit','delivery','agricultural','forestry'}
                data=[tags,*[nt.get(n,{}) for n in path]]
                blocked=any(x.get(v) in denied or 'barrier' in x or any('conditional' in k or k=='oneway' for k in x) for x in data for v in ('access','vehicle','motor_vehicle','motorcar'))
                c['driveway_path_with_restriction_or_barrier_tag' if blocked else 'driveway_path_without_examined_restriction_tag']+=1
                connectors.append([city,r,label,typ,i,a,w,z,ids])
    for (city,r,label),v in keys.items():
        out[city]['distinct_exact_city_street_label_keys']+=1
        if v>1:out[city]['keys_with_multiple_source_objects']+=1
    return dict(scope='exact civil OSM topology only; no road side, legal access, house ordering or native writer',release='NO_GO',
        pins=PINS,stats={city:dict(o) for city,o in zip(CITY,out)},source_street_membership_relations=len(relations),
        full_crosswalk_driveways=connector_count,
        complete_driveways_including_repeated_nodes=complete_with_repeats,component_receipts=sorted(component_receipts),direct_contacts_sha256=sha(canonical(sorted(direct))),
        explicit_connectors_sha256=sha(canonical(sorted(connectors))),s7_emitted=False,s8_emitted=False,s9_emitted=False,destination_emitted=False)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('source','mp0','rd','crosswalk','rd_sidecar','typed','kh','piso'):p.add_argument(name,type=pathlib.Path)
    print(json.dumps(audit(*vars(p.parse_args()).values()),indent=2,sort_keys=True))
