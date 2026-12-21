"""Rebind real search domains to detached *current* physical S5 slots; never a driveable MP0.
DS: frozen historical H26 crosswalk and RD, published O26 civic A/B, exact O25 neutral geometry,
and verified O27 little-endian fields. No house number, permissions or OEM identity is encoded.
"""
import argparse,collections,contextlib,fcntl,hashlib,json,os,sqlite3,struct,sys,tempfile,zipfile
from pathlib import Path
from urllib.parse import quote
P=Path('research/omega-native-open-blocker-001')
H26='a5ffd7ad50fa88d5d7a687bded1161c9364b3f7f5f29209da11ef565b59edf36'
OLD='328b7370fed3a72b881ce81b99c2b1d6b0c9c966bd3e91a843f1f404dd80cdb2'
CP={'a':'12ac3261271f6b1c155167764f90b647def1bc9240e4cbb0406dc43328d33b2e','b':'45811ed647f89e966fdd3381c2f66d567f7dc8f7631fc2de85d07083487f1d1b'}
CW='1f7a77b642a6ecdd6fd221ae6cdb0674a66442c1d094ee2978274cb86c04b9e7'
RD='21605885be4415ad67fbcc126093f5b4febbf61fb90433858bff37283f991108'
MP='2ef24148b1ea44c26621b74e2ff7585fb3e935c02773da1fceb07d24ceb4473f'
def need(x,msg):
    if not x:raise ValueError(msg)
def js(a):return json.dumps(a,separators=(',',':'),sort_keys=True,ensure_ascii=False)
def sha(b):return hashlib.sha256(b).hexdigest()
def pin(p):
    with open(p,'rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def ro(p):
    p=Path(p).resolve(strict=True)
    need(not any(Path(str(p)+s).exists() for s in ('-wal','-journal')),'unsealed SQLite file')
    return sqlite3.connect('file:'+quote(str(p),safe='/')+'?mode=ro&immutable=1',uri=True)
def imports(repo):
    sys.path[:0]=[str(Path(repo)/P/x) for x in ('omega_absolute_026/completion/resources','omega_absolute_026/geometry')]
    import civic_wire_026 as c,native_fields_026 as f
    return c,f
def require_mp0(folder,pin0):
    need(pin(folder/'BUILD.json')==pin0,'wrong MP0 generation')
    m=json.loads((folder/'BUILD.json').read_bytes())
    need(m.get('schema')=='omega027/physical-fields/1' and m.get('status')=='LAB_NON_DRIVABLE_DETACHED_FIELDS' and m.get('mp0_emitted') is False and m.get('drivable') is False and m.get('native_permissions')==0 and m.get('release')=='BLOCKER 001 / NO_GO','unrecognized physical scope')
    need(set(m['artifacts'])=={'S0.body','S4.body','S5.body','slots.sqlite'},'unrecognized physical contract')
    for k,v in m['artifacts'].items():
        f=folder/k;need(f.is_file() and not f.is_symlink() and f.stat().st_size==v['bytes'] and pin(f)==v['sha256'],'corrupt physical artifact '+k)
    return m
def historic(repo,archive,old,db,cat):
    c,f=imports(repo);need(pin(archive)==H26 and pin(old)==OLD,'not exact H26')
    _,_,w,_,_=c.helpers(repo)
    with zipfile.ZipFile(archive) as z:
        cw=z.read('FINAL-CROSSWALK.private.json');rb=z.read('disabled/DUAL.NON_DRIVABLE.rdlogical')
    need((sha(cw),sha(rb))==(CW,RD),'bad crosswalk/RD');n,rd=w.body(rb,4,60)
    mp=Path(repo)/P/'map_factory_002/H26.MAP-FACTORY-002.NON_DRIVABLE.MP0.lab'
    need(pin(mp)==MP,'author metric transaction unavailable')
    image=f.support('h26').parse_mp0(mp.read_bytes(),n)
    known={}
    for way,o,a,b,forward,_,_,copies in json.loads(cw)['records']:
        owners=set();ends=None
        for p,i,*ab in copies:
            page=image.parcels[p];e=page.edges[i]
            need(e.ends==tuple((x,y) for x,y in ab),'author physical end mismatch')
            xy=tuple((page.foreign if x else page.positions)[j] for x,j in e.ends)
            if not forward:xy=xy[::-1]
            need(ends in (None,xy),'conflicting historical physical copies');ends=xy
            owners.add(page.names.get(i))
        need(len(owners)==1,'missing or conflicting RD owners')
        owner=owners.pop()
        if owner is None:continue
        city,attr=struct.unpack_from('<II',rd,60*owner)
        if (city,owner) not in cat.reverse:continue
        need(attr==0 and w.slot(rd[60*owner+24:60*owner+60])==cat.reverse[city,owner],'RD city/name mismatch')
        need((way,o) not in known and forward==(a<b),'ambiguous historic occurrence')
        known[(way,o)]=(a,b,ends,owner)
    del image,cw
    # Compare complete ordered source ways before transferring ownership to a later snapshot.
    # SQL + source identity (not text or proximity), including raw E7 for every segment.
    with contextlib.closing(ro(old)) as prior:
        new=collections.defaultdict(list);olds=collections.defaultdict(list)
        q='select way_id,ordinal,key,a,b,ax,ay,bx,by from segments order by way_id,ordinal'
        cand={w for w,o in known}
        for conn,group in ((prior,olds),(db,new)):
            for wid,*row in conn.execute(q):
                if wid in cand:group[wid].append(tuple(row))
        labels=dict(prior.execute('select id,name from ways'));curr=dict(db.execute('select id,name from ways'))
        tagged={wid for wid,name,tags in db.execute('select id,name,tags from ways') if name and name==json.loads(tags).get('name')}
        good={wid for wid in cand if wid in tagged and labels.get(wid)==curr.get(wid) and olds[wid]==new[wid]}
        matches={}
        for (wid,o),(a,b,xy,owner) in known.items():
            if wid not in good:continue
            ord_,key,n1,n2,x1,y1,x2,y2=olds[wid][o]
            need((ord_,n1,n2)==(o,a,b),'old ordinal/source mismatch')
            xy_now=((f.e5(x1),f.e5(y1)),(f.e5(x2),f.e5(y2)))
            if xy!=xy_now:continue  # old compiler could encode another projected endpoint
            matches[key]=(wid,a,b,xy,owner)
    return matches
def bind(repo,archive,old,geo,civic,cp,mp0,mp0pin,*,road_names=None):
    c,f=imports(repo);m=require_mp0(mp0,mp0pin);la=m['layout'].lower();need(CP.get(la)==cp,'mixed layout of civic and physical S5')
    need(m['geometry_sha256']==pin(geo),'current geometry different from S5 generation')
    with contextlib.closing(c.Catalogue(repo,civic,cp)) as cat,contextlib.closing(ro(geo)) as db,contextlib.closing(ro(mp0/'slots.sqlite')) as slots:
        if road_names is not None:cat.reverse.update(road_names)  # verified separate street-only RD namespace
        matches=historic(repo,archive,old,db,cat)
        seen=set();owners=set(); logical=[];runs=[];wire=bytearray();candidates=len(matches);count_s5=0
        owners_named=collections.Counter()
        paneldesc={p:(off,size) for p,off,size in slots.execute('select panel,s5off,s5size from panels')}
        vertex_panel=None;vertices={}
        body=(mp0/'S5.body').read_bytes();cur=None;off=0
        for p,i,key,wid,n1,n2 in slots.execute('select panel,slot,key,way,a,b from s5 order by panel,slot'):
            count_s5+=1
            if key not in matches:continue
            w,a,b,xy,rd=matches[key];base,size=paneldesc[p]
            need((w,a,b)==(wid,n1,n2) and 0<=i<65536 and 8*(i+1)<=size,'different physical ordinal or source')
            if vertex_panel!=p:
                vertices={s:(node,x,y) for s,node,x,y in slots.execute('select slot,node,x,y from s0 where panel=?',(p,))};vertex_panel=p
            u,v,L=struct.unpack_from('<HHI',body,base+8*i)
            need((vertices[u],vertices[v])==((a,*xy[0]),(b,*xy[1])) and L==f.length(*xy),'physical geometry does not match old exact source')
            if p!=cur:runs.append([p,len(wire),0]);cur=p
            runs[-1][2]+=1;wire+=struct.pack('<HBI',i,0,rd)
            need(key not in seen,'duplicate primary occurrence');seen.add(key);owners.add(rd);logical.append((key,rd));owners_named[rd]+=1
        logical.sort()
        meta={'schema':'omega027-search-s7/1','layout':la,'mp0_manifest_sha256':mp0pin,'civic_manifest_sha256':cp,
              'geometry_sha256':m['geometry_sha256'],'historic_archive_sha256':H26,'historic_rd_sha256':RD,'historic_mp0_sha256':MP,
              'historic_crosswalk_sha256':CW,'candidate_keys_before_physical_selection':candidates,'input_physical_s5':count_s5,
              'emitted_s7':len(logical),'historic_rd_with_physical_names':len(owners),'candidate_not_in_selected_physical_fields':candidates-len(seen),
              'input_s5_without_transferrable_owner':count_s5-len(seen),'scope':'DETACHED_LABELS_ONLY; WHOLE-WAY E7 AND NAME MATCH; STRICT HISTORIC CIVIC OWNERS',
              'logical_sha256':sha((js(logical)+'\n').encode()),'real_s8':0,'oem_verified':False,'route_target':False,'release':'BLOCKER 001 / NO_GO',
              'attribution':'© OpenStreetMap contributors, ODbL 1.0'}
        return meta,bytes(wire),runs
def build(repo,archive,old,geo,civic,cp,mp0,mp0pin,out):
    need(out.name.endswith('.NON_DRIVABLE') and not out.exists(),'fresh private NON_DRIVABLE directory required')
    receipt,wire,runs=bind(repo,archive,old,geo,civic,cp,mp0,mp0pin)
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        d=Path(tmp)/'stage';d.mkdir();(d/'S7.fields').write_bytes(wire)
        (d/'S7.catalog.json').write_text(js({'schema':'omega027-sparse-s7/1','panels':runs})+'\n')
        receipt['artifacts']={n:{'bytes':(d/n).stat().st_size,'sha256':pin(d/n)} for n in ['S7.fields','S7.catalog.json']}
        (d/'S7-EDITION.json').write_text(js(receipt)+'\n');fd=os.open(out.parent,os.O_DIRECTORY)
        try:
            fcntl.flock(fd,fcntl.LOCK_EX);need(not out.exists() and not out.is_symlink(),'refuse existing generation');os.rename(d,out)
        finally:os.close(fd)
    return receipt
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('repo',type=Path);p.add_argument('cmd',choices=['build'])
    for name in ['archive','historical','geometry','civic','mp0','out']:p.add_argument('--'+name,required=True,type=Path)
    for name in ['mp0-pin','civic-pin']:p.add_argument('--'+name,required=True)
    a=p.parse_args();print(js(build(a.repo,a.archive,a.historical,a.geometry,a.civic,a.civic_pin,a.mp0,a.mp0_pin,a.out)))
if __name__=='__main__':main()
