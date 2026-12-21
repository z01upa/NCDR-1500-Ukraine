"""Independent cell/record reader; correlates reopened detached geometry fields, never a native consumer."""
from __future__ import annotations
import contextlib, hashlib, json, sqlite3, sys, zlib
from collections import Counter
from pathlib import Path
from road_strokes import input_db,sha,require,SCHEMA

def axis(n):
    s=1 if n>=0 else -1;a=abs(n);return s*((a+50)//100-int(a%200==50))
def word(bb):
    return int.from_bytes(bb,'big',signed=False)
def signed(bb):
    return int.from_bytes(bb,'big',signed=True)
def unpack(b):
    require(len(b)==30 and b[:8]==bytes.fromhex('1400000000000002') and b[16:18]==b'\x01\x00','unsupported stroke grammar')
    x,y=signed(b[8:12]),signed(b[12:16]);require((x,y)==(signed(b[18:22]),signed(b[22:26])),'header anchor disagrees with first vertex')
    return x,y,x+signed(b[26:28]),y+signed(b[28:30])
def content(path):
    with Path(path).open(encoding='ascii') as f:
        for line in f:yield json.loads(line)
def valid(x,y,u,v):
    if x==u and y==v:return 'COLLAPSED_E5'
    if not (-32768<=u-x<32768 and -32768<=v-y<32768):return 'DELTA_OUTSIDE_I16'
def cells(path,m,*,with_raw=False):
    """Yield (owner, ordinal, directed coordinate tuple) from physical bytes only."""
    nx,ny=m['width'],m['height'];ox,oy=m['origin_e5'];pitch=512
    require(type(nx) is int and type(ny) is int and min(nx,ny)>0 and nx*ny<=500000 and m['pitch_e5']==[512,512] and ox%pitch==0 and oy%pitch==0,'grid domain')
    n=nx*ny;size=path.stat().st_size
    with path.open('rb') as f:
        directory=f.read((n+1)*10); require(len(directory)==(n+1)*10,'short directory')
        require(word(directory[:4])==len(directory) and directory[-10:]==size.to_bytes(4,'big')+bytes(6),'detached member extent / sentinel')
        for owner in range(n):
            j=owner*10;a=word(directory[j:j+4]);length=word(directory[j+4:j+8]);count=word(directory[j+8:j+10]);end=word(directory[j+10:j+14])
            require(len(directory)<=a<=end<=size and length==30*count<=1_000_000 and (end==a)==(count==0) and end-a<=length,'directory row extent')
            if not count: continue
            f.seek(a);buf=f.read(end-a); require(len(buf)==end-a,'short cell')
            if len(buf)<length:
                exp=zlib.decompressobj();buf=exp.decompress(buf,length+1)
                require(exp.eof and not exp.unconsumed_tail and not exp.unused_data,'compressed frame extent')
            require(len(buf)==length,'logical cell extent')
            for i in range(count):
                shape=unpack(buf[30*i:30*i+30]);x,y,u,v=shape
                require(valid(*shape) is None,'unrepresentable or empty stroke')
                require(ox<=x<ox+nx*pitch and oy<=y<oy+ny*pitch and ox<=u<ox+nx*pitch and oy<=v<oy+ny*pitch and (y-oy)//pitch*nx+(x-ox)//pitch==owner,'stroke cell drift')
                yield (owner,i,shape,buf[30*i:30*i+30]) if with_raw else (owner,i,shape)

def _verify(source,out,way,expected,collect):
    out=Path(out);m=json.loads((out/'manifest.json').read_text())
    con,pin,meta=input_db(source,expected); retained={}; cells_seen=set()
    with contextlib.closing(con):
        require(m.get('schema')==SCHEMA and m['geometry_sha256']==pin and m['source_sha256']==meta['source_sha256'] and m['profile']==meta['profile'] and m['way_id']==way,'source/edition mismatch')
        require(m['disposition']=='LAB / NON_DRIVABLE' and m['outer_fea'] is False and m['native_atlas'] is False and m['permissions']==0,'unrecognized disposition')
        names={'TYPE20.NON_DRIVABLE.labparts','bindings.jsonl','holds.jsonl'}
        require(not out.is_symlink() and set(p.name for p in out.iterdir())==(names|{'manifest.json'}),'unexpected private directory inventory')
        require(all((out/n).is_file() and not (out/n).is_symlink() for n in names|{'manifest.json'}),'unexpected private member type')
        require(set(m['files'])==names and all(sha(out/n)==m['files'][n] for n in names),'private member SHA mismatch')
        ox,oy=m['origin_e5'];nx,ny=m['width'],m['height']; prev=None;emitted=0;holds=Counter(); tally=hashlib.sha256()
        query='SELECT s.way_id,p.x,p.y,q.x,q.y FROM segments s JOIN points p ON p.id=s.a JOIN points q ON q.id=s.b WHERE s.key=?'
        def project(key):
            row=con.execute(query,(key,)).fetchone()
            require(row is not None and (way is None or row[0]==way),'unknown key or wrong way')
            return tuple(map(axis,row[1:]))
        for (c,i,shape),binding in zip(cells(out/'TYPE20.NON_DRIVABLE.labparts',m),content(out/'bindings.jsonl'),strict=True):
            co,ordinal,key=binding
            require((co,ordinal)==(c,i) and (prev is None or prev<(c,key)),'duplicate, mixed or reordered logical identity')
            require(shape==project(key),'coordinate/source mismatch')
            prev=c,key;cells_seen.add(c);emitted+=1
            tally.update((json.dumps([key,*shape],separators=(',',':'))+'\n').encode())
            if collect:retained[key]=shape
        prev=None
        for key,reason in content(out/'holds.jsonl'):
            shape=project(key);x,y=shape[:2];order=((y-oy)//512*nx+(x-ox)//512,key)
            require((prev is None or prev<order) and valid(*shape)==reason,'incorrect, duplicate or unordered hold')
            prev=order;holds[reason]+=1
        total=con.execute('SELECT COUNT(*) FROM segments'+(' WHERE way_id=?' if way is not None else ''),() if way is None else (way,)).fetchone()[0]
        require(total==emitted+holds.total()==m['input_rows'] and m['holds']==holds.total() and m['wire_records']==emitted and len(cells_seen)==m['occupied_cells'],'not a complete accounting')
    return dict(profile=m['profile'],way_id=way,geometry_sha256=pin,wire_sha256=m['files']['TYPE20.NON_DRIVABLE.labparts'],bindings_sha256=tally.hexdigest(),records=emitted,occupied=len(cells_seen),holds=dict(holds),whole_fea=False,native_atlas=False,road_permissions=0),retained
def verify(source,out,way=None,expected=None):
    return _verify(source,out,way,expected,False)[0]
def correlate(source,out,fields,way,expected=None):
    # Use independently decoded physical endpoint slots, NOT manifest geometry.
    if way is None:raise ValueError('physical correlation requires a single way')
    sys.path.insert(0,str(Path(__file__).resolve().parent.parent/'geometry'))
    from native_fields_026 import read_fields
    fields=Path(fields);m=json.loads((fields/'BUILD.json').read_text());v,shapes=_verify(source,out,way,expected,True)
    require(m['way_id']==way and m['geometry_sha256']==v['geometry_sha256'] and m['source_sha256']==json.loads((Path(out)/'manifest.json').read_text())['source_sha256'],'physical edition/way mismatch')
    native=read_fields(fields);points=native['points'];edges=native['edges'];cross=m['edges']
    require(len(edges)==len(cross)==len(shapes)>0 and not v['holds'] and set(shapes)=={r['key'] for r in cross},'partial physical coverage or identity')
    forward=0;coord_groups=Counter();slots=set();exact=[]
    for rec in cross:
        slot,k=rec['slot'],rec['key'];require(type(slot) is int and 0<=slot<len(edges) and slot not in slots,'invalid or duplicate physical slot')
        slots.add(slot);a,b,metric=edges[slot];require(0<=a<len(points) and 0<=b<len(points),'bad physical node index')
        ax,ay=points[a];bx,by=points[b];s=shapes[k]
        # O26 field writer declares source orientation; refuse even perfect
        # undirected overlap when a binding silently reverses the source way.
        require(s==(ax,ay,bx,by),'physical orientation/endpoints disagree with FEA source binding')
        forward+=1;coord_groups[tuple(sorted(((ax,ay),(bx,by))))]+=1
        exact.append((slot,k,s))
    return dict(v,physical_slots=len(slots),oriented_matches=forward,ambiguous_unoriented_shapes=sum(n>1 for n in coord_groups.values()),
                slot_to_stroke_sha256=hashlib.sha256(json.dumps(sorted(exact),separators=(',',':')).encode()).hexdigest(),
                correlation='logical key to physically reread S5 endpoint slots and FEA cell record; identity needs both source sidecars',
                full_mp0=False,native_routecalculation=False)
