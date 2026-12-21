"""Optional hydrated dated LAB session. An admitted typed wire-only provider and physical FEA
are joined and fully reread. No geometry SQLite, mappings or neutral artifacts in the result."""
import argparse,collections,hashlib,json,os,struct,sys,tempfile
from contextlib import ExitStack
from pathlib import Path
from factory_029 import enc,need,pin,legacy
def join(repo,lanes,master,master_pin,typed,typed_pin,fea,fea_pin,out):
    repo,lanes,master,typed,fea,out=map(Path,(repo,lanes,master,typed,fea,out))
    need(not out.exists() and out.name.endswith('.NON_DRIVABLE'),'fresh private snapshot target required')
    sys.path.insert(0,str(lanes/'provider'))
    from typed_physical_query_029 import TypedCrossResourceSession
    from cross_resource_session_029 import at,term,modules
    pr,_=modules(repo);reg=pr.baseline(repo)
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp,reg.Bundle(repo,master,master_pin) as a,reg.Bundle(repo,typed,typed_pin) as b:
        tmp=Path(tmp);pa,pb=pr.Provider(a),pr.Provider(b)
        need((a.profile,a.geometry_sha256,a.layout)==(b.profile,b.geometry_sha256,b.layout) and 'MP0' not in a.keys() and 'MP0' not in b.keys(),'generation or scope differs')
        for k in ('CT','CL','RT','RL','RD','CTY','TYP'):need(a.bind(k).sha256==b.bind(k).sha256,'different scoped resource: '+k)
        need(a.bind('RELOCATED.S7').sha256==b.bind('S7').sha256,'relocated S7 differs')
        with pa.open_member('S7.DIRECTORY') as one,pb.open_member('S7.SPANS') as two:need(json.load(one)==json.load(two),'S7 directory differs')
        with pb.open_member('TYPED.DIRECTORY') as td:need(json.load(td)['fields_pin']==a.bind('TYPED.FIELDS').sha256,'typed field inputs differ')
        # Do not publish an edition until the candidate has passed every read.
        v=tmp/'verified.NON_DRIVABLE';files={}
        for k in b.keys():
            f=tmp/k
            with pb.open_member(k) as src,f.open('xb') as dst:
                while part:=src.read(1<<20):dst.write(part)
            files[k]=(f,f.stat().st_size,b.bind(k).sha256)
        files['FEA']=(fea,fea.stat().st_size,fea_pin);pkey=reg.pack(repo,v,a.profile,a.geometry_sha256,a.layout,files)
        nonlabel=pa.open_fea('FEA',expected_sha256=a.bind('FEA').sha256)
        with reg.Bundle(repo,v,pkey) as vpack,TypedCrossResourceSession(repo,pr.Provider(vpack)) as s:
            need(s.fea is not None and 'TYPED.FIELDS' not in vpack.keys(),'physical query without FEA or neutral join')
            before=nonlabel;after=s.fea
            for lev in (0,2,3):
                need(len(before.layers[lev])==len(after.layers[lev]),'changed nonlabel grid')
                for j,(r,z) in enumerate(zip(before.layers[lev],after.layers[lev],strict=True)):
                    need(r[1:]==z[1:] and (not r[3] or before.cell(lev,j)==after.cell(lev,j)),'changed nonlabel physical payload')
            for row in before.layers[1]:need(not row[3],'expected held base label grid')
            xx,yy,X,Y,dx,dy,nx,ny=s.grids[1];labels=collections.Counter();expected=collections.Counter()
            for j,(_,_,_,n) in enumerate(after.layers[1]):
                if not n:continue
                cell=after.cell(1,j);at0=0
                for i in range(n):
                    kind,flags,sub,count,x,y,mask=struct.unpack_from('>BBHiiiB',cell,at0);end=cell.index(b'\0',at0+17)
                    label=cell[at0+17:end];need((kind,flags,sub,count,mask)==(195,7,0,2,1) and len(label) in range(1,35) and struct.unpack_from('>4i',cell,end+1)==(x,y,x,y),'wrong label shape')
                    need(xx<=x<=X and yy<=y<=Y and j==(x-xx)//dx+nx*((y-yy)//dy),'unowned FEA label anchor')
                    labels[j,x,y,label]+=1;at0=end+17
                need(at0==len(cell),'label extent')
            cities=[term(at(s.files['CTY'],94+178*c+34,76)).decode('ascii') for c in range(s.count['CTY'])]
            hits=places=held=0;anchors=collections.defaultdict(set)
            for rd in range(s.count['RD']):
                c,slot=struct.unpack('<I20x36s',at(s.files['RD'],94+60*rd,60));name=term(slot)
                res=s.find(cities[c],name.decode('ascii'));need(res['match']['rd']==rd and res['edges'],'physical lookup failed')
                hits+=1;places+=len(res['edges'])
                shape=min((*t['coords'][0],*t['coords'][1]) for t in res['edges']);x,y=shape[:2];ci=(x-xx)//dx+nx*((y-yy)//dy)
                anchors[ci].add(shape)
                if len(name)<=34:expected[ci,x,y,name]+=1
                else:held+=1
            for ci,wanted in anchors.items():
                data=after.cell(0,ci);actual=set()
                for k,f,sub,c,x,y,m,z,U,V,du,dv in struct.iter_unpack('>BBHiiiBBiihh',data):actual.add((x,y,x+du,y+dv))
                need(wanted.issubset(actual),'anchor without corresponding FEA stroke')
            need(expected==labels,'type195 differs from independently queried CT→S7→S5→S0/S2 anchors')
            hh=hashlib.sha256()
            for (j,x,y,n),mult in sorted(labels.items()):hh.update(struct.pack('>IiiII',j,x,y,mult,len(n))+n)
        os.rename(v,out)
    return dict(profile=a.profile,layout=a.layout,source_master_pin=master_pin,source_typed_pin=typed_pin,final_pack_pin=pkey,fea_sha256=fea_pin,actual_civic_street_queries=hits,reread_typed_s7=places,verified_FEA_literal_labels=sum(labels.values()),withheld_oversize_literal_names=held,logical_labels_sha256=hh.hexdigest(),unchanged_levels=[0,2,3],neutral_SQLite_needed_by_provider=False,full_dated_mp0=False,real_s8=0,native_accepted=0,permissions=0)
def lookup(repo,lanes,snapshot,edition,city,street):
    """Read one street and its selected visual anchor from the actual output pack only."""
    sys.path.insert(0,str(Path(lanes)/'provider'))
    from typed_physical_query_029 import TypedCrossResourceSession
    from cross_resource_session_029 import modules
    pr,_=modules(repo);reg=pr.baseline(repo)
    with reg.Bundle(repo,Path(snapshot),edition) as b,TypedCrossResourceSession(repo,pr.Provider(b)) as s:
        row=s.find(city,street)
        if not row.get('match'):return dict(matched=False,edition=edition,route_permission=None,native=False)
        xy=min((*r['coords'][0],*r['coords'][1]) for r in row['edges']);x,y=xy[:2];word=row['match']['street'].encode('ascii');g=s.grids[1];cell=(y-g[1])//g[5]*g[6]+(x-g[0])//g[4]
        labels=[];buf=s.fea.cell(1,cell);off=0
        for i in range(s.fea.layers[1][cell][3]):
            k,fl,sub,c,u,v,mask=struct.unpack_from('>BBHiiiB',buf,off);last=buf.index(b'\0',off+17);text=buf[off+17:last]
            need((k,fl,sub,c,mask)==(195,7,0,2,1) and struct.unpack_from('>4i',buf,last+1)==(u,v,u,v),'unsupported physical FEA label')
            if (x,y,word)==(u,v,text):labels.append((1,cell,i))
            off=last+17
        need(off==len(buf) and bool(labels)==(len(word)<=34),'unexpected or missing physical label')
        return dict(matched=True,edition=edition,city=row['match']['city'],street=row['match']['street'],rd=row['match']['rd'],named_physical_s7=len(row['edges']),s0_s2_endpoint_reads=2*len(row['edges']),label_physical_references=labels,oversize_literal_held=len(word)>34,scope='LAB typed physical graph and graphic evidence, not a destination',route_permission=None,native=False)
def hydrate(repo,lanes,master,master_pin,typed,typed_pin,out):
    """Generate the label container from the admitted physical snapshot, then independently admit it."""
    lanes=Path(lanes);sys.path.insert(0,str(lanes/'nav'))
    import dated_labels_029
    with tempfile.TemporaryDirectory(dir=Path(out).parent) as t:
        candidate=Path(t)/'hydrated.NON_DRIVABLE.fealab'
        result=dated_labels_029.build(Path(repo),lanes/'provider',Path(master),master_pin,candidate)
        return join(repo,lanes,master,master_pin,typed,typed_pin,candidate,result['result_fea_sha256'],out)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('repo','lanes','master','master_pin','typed','typed_pin','fea','fea_pin','out'):p.add_argument(k)
    print(enc(join(**vars(p.parse_args()))).decode(),end='')
