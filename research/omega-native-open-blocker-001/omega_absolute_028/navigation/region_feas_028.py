"""Reframe physically qualified O26/O27 dated type-20 cells. No fabricated coarse styles, labels or MP0."""
import argparse,collections,hashlib,json,resource,struct,sys,time
from pathlib import Path
from fea_container_028 import need,write_new,pin,STAGES,SCALES
def build(base,geometry,dest):
    t=time.monotonic();dest=Path(dest);dest.mkdir(exist_ok=False);base=Path(base)
    sys.path.insert(0,str(base/STAGES/'omega_absolute_026/navigation'))
    from road_strokes import build as old
    profile_dir=dest/'cells';m=old(geometry,profile_dir)
    ref=json.loads((base/STAGES/'omega_absolute_026/navigation/REGIONAL-STROKE-RECEIPTS.json').read_bytes())[m['profile']]
    wire=profile_dir/'TYPE20.NON_DRIVABLE.labparts';src=wire.read_bytes()
    need(pin(wire)==ref['detached_wire_sha256'] and m['geometry_sha256']==ref['geometry_sha256'] and m['source_sha256']==ref['source_sha256'] and m['wire_records']==ref['wire_records'] and m['holds']==sum(ref['held'].values()),'detached fields not reproduced')
    w,h=m['width'],m['height'];n=w*h;ox,oy=m['origin_e5'];table=bytearray(src[:10*(n+1)]);need(len(table)==10*(n+1),'short source catalogue')
    maxraw=maxstore=0
    for i in range(n+1):
        off,raw,count=struct.unpack_from('>IIH',table,i*10)
        if i<n:
            after=struct.unpack_from('>I',table,i*10+10)[0]
            need(len(table)<=off<=after<=len(src) and 0<=after-off<=raw==30*count,'bad source row')
            maxraw=max(maxraw,raw);maxstore=max(maxstore,after-off)
        else:need((off,raw,count)==(len(src),0,0),'wrong terminal')
        struct.pack_into('>I',table,i*10,404+off)
    res=bytearray(404)+table+src[len(table):]
    hdr=bytearray(404);struct.pack_into('>III',hdr,88,4,maxraw,maxstore);carry=[0]*4
    for j,keys in enumerate(SCALES):
        carry[:len(keys)]=keys;at=404 if j==0 else len(res)
        dx,dy,nx,ny=(512,512,w,h) if j==0 else (w*512,h*512,1,1)
        struct.pack_into('>19i',hdr,100+76*j,ox,oy,ox+512*w-1,oy+512*h-1,dx,dy,nx,ny,0,len(keys),*carry,0,0,0,0,at)
        if j:res+=struct.pack('>IIH',at+20,0,0)*2
    res[:404]=hdr;path=dest/'REGION.NON_DRIVABLE.fealab';write_new(path,res)
    # Separate provider checks actual absolute level and cell extents/decompression; decode every record.
    from viewer_028 import recs
    from container_reader_028 import FeaReader
    fr=FeaReader(lambda:path.open('rb'),len(res));digest=hashlib.sha256();seen=0;occ=0
    for i,(_,_,_,count) in enumerate(fr.layers[0]):
        oldoff,rawold,oldn=struct.unpack_from('>IIH',src,10*i)
        nextoff=struct.unpack_from('>I',src,10*i+10)[0];newoff,stored,rawnew,newn=fr.layers[0][i]
        need((oldoff+404,nextoff-oldoff,rawold,oldn)==(newoff,stored,rawnew,newn),'reframed metadata drift')
        need(src[oldoff:nextoff]==res[newoff:newoff+stored],'changed stored cell bytes')
        if not count:continue
        occ+=1;logical=fr.cell(0,i);digest.update(struct.pack('>I',i)+logical)
        for (x,y,u,v),label in recs(logical,count,0):
            need((x-ox)//512+((y-oy)//512)*w==i and label is None,'owner mismatch');seen+=1
    need(occ==ref['occupied_cells'] and seen==ref['wire_records'] and all(rows[0][1:]==(0,0,0) for rows in fr.layers[1:]),'independent totals')
    return dict(schema='o28/complete-held-frame-from-dated-type20/1',profile=m['profile'],source_sha256=m['source_sha256'],geometry_sha256=m['geometry_sha256'],
        detached_sha256=ref['detached_wire_sha256'],fea_sha256=pin(path),bytes=len(res),catalogued_cells=n,occupied=occ,type20_records=seen,logical_occupied_cells_sha256=digest.hexdigest(),collapsed_held=m['holds'],
        profile_source_segments=m['input_rows'],empty_coarse_levels=[1,2,3],dated_mp0_dependency='NOT_QUALIFIED',native_atlas=False,drivable=False,
        elapsed_s=round(time.monotonic()-t,4),process_max_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        scope='New complete four-level inert framing of existing dated type20 rows; compressed cell payloads preserved exactly, all absolute pointers rebased and checked. Geometry-only. Empty unqualified higher layers are not confirmed absence on device.')
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('repo');p.add_argument('geometry');p.add_argument('output');a=p.parse_args();print(json.dumps(build(a.repo,a.geometry,a.output),indent=2,sort_keys=True))
