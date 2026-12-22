"""Apply the O31 resource field writer to independent physical observations.
Blind to the PDX target bucket keys, bucket frequencies and all *interior* offsets.
Category boundaries are conditioned on observed category counts + first bucket offsets.
No membership, routing or release identity is generated.
"""
import argparse,collections,hashlib,json,runpy,struct,sys
from pathlib import Path
T='research/omega-native-open-blocker-001'
def need(x,msg):
    if not x:raise ValueError(msg)
def own_rows(b,lo,hi):
    while lo<hi:
        s=lo
        for skip in (0,8,0,20):
            end=b.find(b'\0',lo,hi);need(end>=lo,'bad string')
            lo=end+1+skip
        need(lo<=hi,'row length')
        yield struct.unpack_from('>ii',b,lo-20),lo-s
    need(lo==hi,'category tail')
def verify(repo,writer,iso,edition):
    tree=repo/T
    sys.path[:0]=[str(tree/'genesis_001'),str(tree/'map_factory_004')]
    import regional_metadata as media
    from resource_coherence import zip1
    mk=runpy.run_path(str(writer))['pdx_table'];need(edition!='7190' and edition in media.ISOS,'GIS disc only')
    with iso.open('rb') as f:
        need(hashlib.file_digest(f,'sha256').hexdigest()==media.ISOS[edition],'unqualified source')
        d=media.directory(f,media.directory(f,media.ir(media.read(f,32768,2048)[156:190]))['DB'])
        ext,=tuple(v for k,v in d.items() if k.endswith('.PDX'));b=media.read(f,*ext)
    if b[:4]==b'zip\1':b=zip1(b)[0]
    x,y,X,Y,_,_,nc,cp,_,di,_,_,buckets,dj,total,d2=struct.unpack_from('>6i10I',b,94)
    need(d2-dj==12*buckets and cp==158,'bad region');mm=[];seen=0;extra=0
    for _ in range(nc):
        cp=b.index(0,cp,di)+1
        cat,_,_,_,dx,dy,nx,ny,nb,start,_=struct.unpack_from('>10IB',b,cp);cp+=41
        need(start==seen*12 and dx>0 and dy>0 and nx==(X-x+dx-1)//dx and ny==(Y-y+dy-1)//dy,'bad frame')
        def bound(i):
            return len(b) if i==buckets else d2+int.from_bytes(b[dj+i*12+8:dj+i*12+12],'big')
        lo,hi=bound(seen),bound(seen+nb);seen+=nb
        # Only the two external category boundaries were read; each interior cell key and
        # all row counts and offsets are predicted independently from item data, then compared.
        groups=[]
        for (u,v),n in own_rows(b,lo,hi):
            need(x<=u<X and y<=v<Y,'row outside grid');key=((u-x)//dx)*ny+(v-y)//dy
            if not groups or groups[-1][0]!=key:
                need(not groups or groups[-1][0]<key,'nonmonotone bucket producer input');groups.append((key,[]))
            groups[-1][1].append(n);extra+=1
        need(len(groups)==nb,'inferred cell count differs');mm.append(groups)
    need(cp==di and seen==buckets and extra==total,'category or record completeness')
    wire,n=mk(mm);need(wire==b[dj:d2] and n==len(b)-d2,'O31 resource field writer disagrees')
    return {'edition':edition,'source_sha256':media.ISOS[edition],'actual_secondary_PDX_rows':extra,'categories':nc,'actual_directory_entries_reconstructed_from_rows':seen,'physical_directory_bytes_exact':len(wire),'absolute_row_bytes_checked':n,'field_sha256':hashlib.sha256(wire).hexdigest(),'group_internal_keys_offsets_and_frequencies_supplied_to_reader':False,'conditioning':'observed membership, per-category extent, physical format and grid; not an OSM selector, zero new full dated PDX','native':False}
if __name__=='__main__':
    q=argparse.ArgumentParser();q.add_argument('repo',type=Path);q.add_argument('writer',type=Path);q.add_argument('iso',type=Path);q.add_argument('edition');print(json.dumps(verify(**vars(q.parse_args())),sort_keys=True,indent=2))
