"""Detached FEA type-20 road cell compiler; no OEM file/header, permissions or device output."""
from __future__ import annotations
import argparse, contextlib, hashlib, itertools, json, os, sqlite3, struct, sys, tempfile, zlib
from pathlib import Path

WIRE = struct.Struct(">BBHiiiBBiihh")
ENTRY = struct.Struct(">IIH")
PITCH = 512
PINS = set("""
b1fa0e59ebc288fd7287e79c43414e67dfc9bde3dbacc8a9fe2fccff871fc07c
cc9b7fd7bd1e8020c00fb2c73311f36f338fbad70d0d59a273bcb3d443c025a6
d05cc78c5b65eee5be767622c355e1d45348ac9646d98a34653f105d5c2a8f69
17c8c86f2f5fb3178fd892219fb5bf8ef8dbd8975d9026c06559a269bd120330
ac4ba1a80ab29b8085f5382620e359c65475bee8927102661cf63f8141920e94
""".split())
SCHEMA = "o26/detached-type20/v1"
def require(flag,msg):
    if not flag: raise ValueError(msg)
def sha(path):
    with Path(path).open('rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()
def compact(row):
    return json.dumps(row,ensure_ascii=True,separators=(',',':'),sort_keys=True)
def snap(n):
    q,r=divmod(n,100);return q+int(r>50 or r==50 and q%2==1)
def encode(x,y,u,v):
    return WIRE.pack(20,0,0,2,x,y,1,0,x,y,u-x,v-y)
def state(x,y,u,v):
    if (x,y)==(u,v): return "COLLAPSED_E5"
    if not (-32768<=u-x<=32767 and -32768<=v-y<=32767): return "DELTA_OUTSIDE_I16"
    return None
def input_db(path,expected=None):
    path=Path(path).resolve(strict=True); pin=sha(path)
    require(pin==expected if expected is not None else pin in PINS,'unknown/mismatched geometry DB SHA (pin non-reference inputs explicitly)')
    db=sqlite3.connect(path.as_uri()+'?mode=ro&immutable=1',uri=True)
    try:
        meta=dict(db.execute('SELECT k,v FROM meta'))
        require(meta.get('schema')=='omega025-neutral/v1' and meta.get('disposition')=='LAB_NON_DRIVABLE_NOT_MP0','not an O25 geometry source')
        return db,pin,meta
    except Exception:
        db.close();raise

def build(source,output,way=None,expected=None):
    out=Path(output).absolute()
    if out.exists(): raise FileExistsError(out)
    con,pin,meta=input_db(source,expected)
    with contextlib.closing(con), tempfile.TemporaryDirectory(prefix='.stroke-',dir=out.parent) as tmp:
        work=Path(tmp)/'product';work.mkdir()
        where=' WHERE way_id=?' if way is not None else ''
        args=() if way is None else (way,)
        con.create_function('e5',1,snap,deterministic=True)
        # Sort on disk if required. Parts carry pixel geometry only: do not read
        # physical copies, access tags or use XY equality to merge segment IDs.
        bounds=con.execute('SELECT min(min(ax,bx)),min(min(ay,by)),max(max(ax,bx)),max(max(ay,by)),count(*) FROM segments'+where,args).fetchone()
        require(bounds[-1]>0,'no segments for selected edition/way')
        lo_x,lo_y,hi_x,hi_y=map(snap,bounds[:4]); gx=lo_x//PITCH;gy=lo_y//PITCH
        nx=hi_x//PITCH-gx+1;ny=hi_y//PITCH-gy+1
        require(0<nx*ny<=500000,'detached dense directory outside bounded layout')
        con.create_function('cell',2,lambda x,y:(snap(y)//PITCH-gy)*nx+snap(x)//PITCH-gx,deterministic=True)
        rows=con.execute('SELECT cell(ax,ay) c,key,e5(ax),e5(ay),e5(bx),e5(by) FROM segments'+where+' ORDER BY c,key',args)
        path=work/'TYPE20.NON_DRIVABLE.labparts'; slots=nx*ny
        first=(slots+1)*ENTRY.size; row_count=occupied=comps=held=0
        with path.open('xb+') as f,(work/'bindings.jsonl').open('x',encoding='ascii',newline='\n') as ids, (work/'holds.jsonl').open('x',encoding='ascii',newline='\n') as refuse:
            f.write(bytes(first)); ptr=first; prev=0
            for c,part in itertools.groupby(rows,lambda r:r[0]):
                require(prev<=c<slots,'wrong cell')
                for missing in range(prev,c):
                    f.seek(missing*10);f.write(ENTRY.pack(ptr,0,0))
                raw=bytearray();count=0
                for _,key,x,y,u,v in part:
                    reason=state(x,y,u,v)
                    if reason:
                        refuse.write(compact([key,reason])+'\n');held+=1;continue
                    require(count<33333,'one diagnostic cell exceeds one megabyte logical bound')
                    raw.extend(encode(x,y,u,v))
                    ids.write(compact([c,count,key])+'\n');count+=1
                packed=zlib.compress(raw,9) if raw else b''
                stored=packed if len(packed)<len(raw) else raw
                f.seek(c*10);f.write(ENTRY.pack(ptr,len(raw),count))
                f.seek(ptr);f.write(stored);ptr+=len(stored);row_count+=count;occupied+=int(count>0);comps+=int(len(stored)<len(raw));prev=c+1
            f.seek(prev*10);f.write(ENTRY.pack(ptr,0,0)*(slots-prev+1))
        manifest={'schema':SCHEMA,'profile':meta['profile'],'origin_e5':[gx*PITCH,gy*PITCH],'pitch_e5':[PITCH,PITCH],'width':nx,'height':ny,
            'geometry_sha256':pin,'source_sha256':meta['source_sha256'],'way_id':way,'input_rows':bounds[-1],
            'wire_records':row_count,'holds':held,'occupied_cells':occupied,'compressed_cells':comps,
            'disposition':'LAB / NON_DRIVABLE','outer_fea':False,'native_atlas':False,'permissions':0,
            'files':{p.name:sha(p) for p in work.iterdir()}}
        (work/'manifest.json').write_text(compact(manifest)+'\n',encoding='ascii')
        # Stage-to-fresh-directory, refuse replacement of populated generation.
        os.rename(work,out)
    return manifest

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('command',choices=['build','verify','correlate']);p.add_argument('source',type=Path);p.add_argument('output',type=Path);p.add_argument('fields',nargs='?',type=Path);p.add_argument('--way',type=int);p.add_argument('--expect-sha')
    a=p.parse_args()
    if a.command=='correlate' and (not a.fields or a.way is None): p.error('correlate needs field directory and --way')
    if a.command!='correlate' and a.fields: p.error('unexpected field directory')
    if a.command=='build': result=build(a.source,a.output,a.way,a.expect_sha)
    else:
        from read_strokes import verify,correlate
        result=correlate(a.source,a.output,a.fields,a.way,a.expect_sha) if a.command=='correlate' else verify(a.source,a.output,a.way,a.expect_sha)
    print(json.dumps(result,ensure_ascii=False,sort_keys=True))
if __name__=='__main__':main()
