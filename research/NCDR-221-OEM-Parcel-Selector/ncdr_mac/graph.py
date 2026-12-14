"""Block-local undirected incidence, NOT navigation or a routing oracle.
Layout evidence: geometry_breakthrough/topology_v6 and module_recovery_v13.
OSM importer is intentionally limited to small UTF-8 highway extracts.
"""
import json, math, struct
from pathlib import Path
from collections import Counter, defaultdict
import xml.etree.ElementTree as ET

FORMAT='NCDR_INTERMEDIATE_GRAPH'
LIMIT=8*1024*1024

def _read(path):
    with open(path,'rb') as f:
        data=f.read(LIMIT+1)
    if len(data)>LIMIT: raise ValueError('graph input exceeds 8 MiB')
    return data.decode('utf-8-sig')

def load_graph(path):
    if Path(path).suffix.lower() in ('.osm','.xml'): return from_osm(path)
    return json.loads(_read(path))

def from_osm(path):
    text=_read(path)
    if '<!' in text.replace('<!--','') or '\0' in text: raise ValueError('unsupported XML declaration')
    try: tree=ET.fromstring(text)
    except ET.ParseError as e: raise ValueError(str(e)) from e
    if tree.tag!='osm': raise ValueError('expected OSM XML')
    nodes=[]; edges=[]; restrictions=[]; used=set()
    for w in tree.findall('way'):
        tags={t.attrib['k']:t.attrib['v'] for t in w.findall('tag')}
        if 'highway' not in tags: continue
        refs=[n.attrib['ref'] for n in w.findall('nd')]
        if len(refs)<2: raise ValueError('road without endpoints')
        used.update(refs)
        one=tags.get('oneway','').lower()
        direction={'yes':'forward','true':'forward','1':'forward','-1':'reverse',
                   'no':'both','0':'both','false':'both'}.get(one,'unknown')
        for i,(a,b) in enumerate(zip(refs,refs[1:])):
            edges.append(dict(id=w.attrib['id']+':'+str(i),a=a,b=b,direction=direction,
                              way=w.attrib['id'],attributes=tags))
    for n in tree.findall('node'):
        if n.attrib['id'] in used:
            nodes.append(dict(id=n.attrib['id'],lat=float(n.attrib['lat']),lon=float(n.attrib['lon'])))
    for r in tree.findall('relation'):
        tags={x.attrib['k']:x.attrib['v'] for x in r.findall('tag')}
        if tags.get('type')=='restriction':
            restrictions.append(dict(id=r.attrib['id'],tags=tags,members=[m.attrib for m in r.findall('member')]))
    return dict(format=FORMAT,version=1,nodes=nodes,edges=edges,restrictions=restrictions,
                source='OSM',attribution='© OpenStreetMap contributors · ODbL · https://www.openstreetmap.org/copyright',
                limitations=['Explicit oneway only; restrictions retained, not applied','Not an OEM map'])

def from_block(raw,block_id=2738):
    if not 46<=len(raw)<=65535: raise ValueError('invalid decoded block size')
    offsets=[]; counts=[]
    for n in range(11):
        pos,count=struct.unpack_from('<HH',raw,n*4)
        offsets.append(pos); counts.append(count)
    if (offsets!=sorted(offsets) or offsets[0]!=46 or offsets[-1]+int.from_bytes(raw[44:46],'little')!=len(raw)
        or counts[0]!=counts[4] or offsets[5]-offsets[4]!=10*counts[4]
        or offsets[6]-offsets[5]!=14*counts[5]): raise ValueError('section bounds or stride')
    nodes=[]; edges=[]; head=0
    while head<counts[4]:
        pos=offsets[4]+10*head
        size=raw[pos]&15
        if not 1<=size<=7: raise ValueError('unknown node degree')
        high=size>=5
        end=pos+(20 if high else 10)
        if end>offsets[5]: raise ValueError('missing continuation')
        refs=struct.unpack_from('<%dH'%size,raw,pos+(4 if high else 2))
        if max(refs)>=counts[5]: raise ValueError('bad section4 edge reference')
        nodes.append(dict(id=str(head),incidence=list(map(str,refs)),record_hex=raw[pos:end].hex()))
        head+=2 if high else 1
    secondary=set()
    for index in range(counts[5]):
        pos=offsets[5]+14*index
        flags=struct.unpack_from('<H',raw,pos)[0]
        ends=[]
        for offset,mask in ((6,4096),(8,8192)):
            num=struct.unpack_from('<H',raw,pos+offset)[0]
            if flags & mask:
                if num>=counts[2]: raise ValueError('secondary index')
                key='s:'+str(num)
                secondary.add(key)
            else:
                if num>=counts[4]: raise ValueError('primary index')
                key=str(num)
            ends.append(key)
        edges.append(dict(id=str(index),a=ends[0],b=ends[1],direction='unknown',record_hex=raw[pos:pos+14].hex()))
    nodes.extend(dict(id=k,secondary=True) for k in sorted(secondary))
    return dict(format=FORMAT,version=1,source='EUZ_SECTION_4_5',block_id=block_id,nodes=nodes,edges=edges,
                physical_node_records=counts[4],secondary_count=len(secondary),
                limitations=['Block-local only; secondary identities unresolved','OEM_ROUTING_UNVERIFIED','HARDWARE_UNVERIFIED'])

def _key(v):
    if type(v) not in (int,str) or not str(v).strip(): raise ValueError('invalid identifier')
    return str(v)

def _index(g):
    if not isinstance(g,dict) or g.get('format')!=FORMAT or g.get('version',1)!=1: raise ValueError('unsupported graph')
    if not all(isinstance(g.get(k),list) for k in ('nodes','edges')): raise ValueError('nodes and edges must be lists')
    ns={}; es={}; inc=defaultdict(list); neighbors=defaultdict(set); errors=[]
    def error(msg):
        if len(errors)<100: errors.append(msg)
    for n in g['nodes']:
        if not isinstance(n,dict): raise ValueError('invalid node')
        key=_key(n.get('id'))
        if key in ns: error('duplicate node '+key)
        ns[key]=n
        if 'lat' in n or 'lon' in n:
            for field,bound in [('lat',90),('lon',180)]:
                v=n.get(field)
                if type(v) not in (int,float) or not -bound<=v<=bound: error('bad coordinate '+key)
    for edge in g['edges']:
        if not isinstance(edge,dict): raise ValueError('invalid edge')
        key=_key(edge.get('id')); a=_key(edge.get('a')); b=_key(edge.get('b'))
        if key in es: error('duplicate edge '+key)
        es[key]=edge
        if edge.get('direction','unknown') not in ('both','forward','reverse','unknown'): error('bad direction '+key)
        if a not in ns or b not in ns:
            error('dangling endpoint '+key); continue
        inc[a].append(key); inc[b].append(key)
        neighbors[a].add(b); neighbors[b].add(a)
    for k,n in ns.items():
        if 'incidence' in n or (g.get('source')=='EUZ_SECTION_4_5' and not k.startswith('s:')):
            refs=n.get('incidence')
            if not isinstance(refs,list) or Counter(map(_key,refs))!=Counter(inc[k]): error('back-reference mismatch '+k)
    remaining=set(ns); sizes=[]
    while remaining:
        work=[remaining.pop()]; size=0
        while work:
            k=work.pop(); size+=1
            for v in neighbors[k]:
                if v in remaining: remaining.remove(v); work.append(v)
        sizes.append(size)
    return dict(valid=not errors,errors=errors,node_count=len(ns),edge_count=len(es),
                component_count=len(sizes),largest_component=max(sizes,default=0),
                source=g.get('source','intermediate'),block_id=g.get('block_id'),limitations=g.get('limitations',[])),ns,es,inc,neighbors

def validate(graph):
    return _index(graph)[0]

def inspect(graph,id=None):
    summary,ns,es,inc,neighbors=_index(graph)
    if id is None: return summary
    key=str(id); typ=''
    if key.startswith(('node:','edge:')): typ,key=key.split(':',1)
    out=dict(summary)
    if typ!='edge' and key in ns:
        out.update(node=ns[key],incident_edges=inc[key],neighbors=sorted(neighbors[key]))
    if typ!='node' and key in es:
        edge=es[key]; ends=[str(edge[x]) for x in ('a','b')]
        out.update(edge=edge,back_references={x:inc[x] for x in ends},
                   adjacent_edges=sorted(set(inc[ends[0]]+inc[ends[1]])-{key}))
    if 'edge' not in out and 'node' not in out: raise ValueError('identifier not found: '+key)
    return out
