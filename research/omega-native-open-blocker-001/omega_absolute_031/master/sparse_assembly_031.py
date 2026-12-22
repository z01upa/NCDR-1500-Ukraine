"""Accept sparse fields only when two independently built products bind the same edition, slot and physical end."""
import argparse,contextlib,hashlib,json,sqlite3,struct,sys
from pathlib import Path
from civic_fea_031 import req,ro,sha
def verify(geometry,spans,extension,metric_lib,s4=None):
    sys.path.insert(0,str(Path(metric_lib).resolve()))
    from metric_control_031 import compile_metric
    def e5(t):
        n,r=divmod(t,100)
        return n+int(r>50 or r==50 and n%2)
    counts={'parcels':0,'S5':0,'metric_qualified':0,'metric_held':0,'source_degree_one_candidate_matched_to_same_S5_side':0}
    seen=set();hashes={};rows_for_s4={};fingerprints=[]
    if s4 is not None:
        with open(s4) as f:
            for line in f:
                item=json.loads(line);key=(item['parcel'],item['physical_s5_slot'],item['side'])
                req(key not in rows_for_s4,'duplicate claimed S4 projection');rows_for_s4[key]=item
    h=hashlib.sha256();sp=sha(spans)
    with contextlib.closing(ro(geometry)) as g,contextlib.closing(ro(spans)) as p,contextlib.closing(ro(extension)) as x:
        m=dict(x.execute('select * from inputs'));q=dict(p.execute('select * from meta'))
        req(m['source_geometry']==q['geometry']==sha(geometry) and m['partial_sha256']==sp and m['layout']==q['layout'],'cross-edition refusal')
        for panel,rows,mask,values,nS10,offsets in x.execute('select * from masked_s5_s10 order by parcel'):
            old=p.execute('select span5,typebits from pages where parcel=?',(panel,)).fetchone()
            req(old and len(old[0])==rows*8 and len(values)==2*rows and values==old[1] and mask==0xb000 and nS10==0 and offsets==bytes((2,0)),'partial fields or terminal mismatch')
            ns={(f,i):n for f,i,n in p.execute('select foreign_bit,slot,node from nodes where parcel=?',(panel,))}
            for slot,key in p.execute('select slot,key from slots where parcel=? order by slot',(panel,)):
                v,=struct.unpack_from('<H',values,slot*2);left,right,w=struct.unpack_from('<HHI',old[0],slot*8);ends=[ns[((v>>12)&1,left)],ns[((v>>13)&1,right)]]
                a,b,x1,y1,x2,y2=g.execute('select a,b,ax,ay,bx,by from segments where key=?',(key,)).fetchone();req(ends==[a,b],'source-to-wire endpoint mismatch')
                mword=compile_metric(((e5(x1),e5(y1)),(e5(x2),e5(y2))),has_s10=False,has_compiled_e5_endpoints=True,verified_domain=True)
                if mword is None: counts['metric_held']+=1
                else:req(mword==w.to_bytes(4,'little'),'wrong metric or dated edge');counts['metric_qualified']+=1
                for side,nd in enumerate((left,right)):
                    t=(panel,slot,side)
                    if t in rows_for_s4:
                        item=rows_for_s4[t];req(item.get('physical_emission_authorized') is False and item.get('classification')=='HELD_LOCAL_INCIDENCE_ONLY','unwitnessed S4 must remain HELD')
                        mm=item['head_relative_candidate_masks']
                        req(item['edition']==sp and item['typed_node']==ends[side] and item['edge']==key and not v&(4096<<side) and item['local_s0_slot']==nd and mm==[[0,31,1+16*side],[2,255,slot%256],[3,255,slot//256]],'wrong S4-to-S5 arm or unrelated edition')
                        seen.add(t);counts['source_degree_one_candidate_matched_to_same_S5_side']+=1
                fingerprints.append(json.dumps([panel,key,a,b,w,mword is not None,[(side, ends[side]) for side in (0,1) if (panel,slot,side) in rows_for_s4]],separators=(',',':')))
                counts['S5']+=1
            counts['parcels']+=1
        req(counts['parcels']==p.execute('select count(*) from pages').fetchone()[0] and len(seen)==len(rows_for_s4),'source page/projection bypass')
        return {'scope':'Actual S5/S10 partial and strictly candidate-only S4 join; source degree cannot prove physical S4. No emitted S4, no full S4/S5/MP0; unknown fields absent','qualified_S4_heads':0,'profile':q['profile'],'layout':q['layout'],'geometry_sha256':sha(geometry),'spans_sha256':sp,'extension_sha256':sha(extension),'s4_sha256':sha(s4) if s4 else None,'counts':counts,'logical_claims_sha256':hashlib.sha256(('\n'.join(sorted(fingerprints))+'\n').encode()).hexdigest(),'source_metric_domain':'Only direct documented model in observed word/coordinate extent. Other records remain held.','native':False,'road_permissions':0}
if __name__=='__main__':
    p=argparse.ArgumentParser();[p.add_argument(x,type=Path) for x in ('geometry','spans','extension','metric_lib')];p.add_argument('--s4',type=Path);print(json.dumps(verify(**vars(p.parse_args())),sort_keys=True,indent=2))
