"""Independent BFS membership readback, not union-find, on complete typed vertex sets."""
from array import array
from collections import deque
import argparse,hashlib,json,sqlite3,struct
from pathlib import Path
def bfs_verify(db,author):
    with db.open('rb') as f: src=hashlib.file_digest(f,'sha256').hexdigest()
    rep=json.loads(author.read_text()); c=sqlite3.connect(db.resolve().as_uri()+'?mode=ro&immutable=1',uri=True)
    ids=sorted(r[0] for r in c.execute('select a from segments union select b from segments'))
    pos={n:i for i,n in enumerate(ids)}; u=array('I');v=array('I');flag=bytearray()
    for a,b,x,y,z,t in c.execute('select a,b,ax,ay,bx,by from segments'):
        u.append(pos[a]);v.append(pos[b]);flag.append((round(x/100),round(y/100))==(round(z/100),round(t/100)))
    c.close(); checked={}
    for remove,label in ((False,'original'),(True,'after_delete_all')):
        deg=array('I',[0])*len(ids)
        for a,b,h in zip(u,v,flag):
            if remove and h:continue
            deg[a]+=1;deg[b]+=1
        offset=array('I',[0])
        for d in deg:offset.append(offset[-1]+d)
        dest=array('I',[0])*offset[-1];w=array('I',offset)
        for a,b,h in zip(u,v,flag):
            if remove and h:continue
            dest[w[a]]=b;dest[w[b]]=a;w[a]+=1;w[b]+=1
        UNSEEN=2**32-1;labelled=array('I',[UNSEEN])*len(ids);cc=0
        for start in range(len(ids)):
            if labelled[start]!=UNSEEN:continue
            labelled[start]=start;q=deque([start]);cc+=1
            while q:
                node=q.popleft()
                for j in range(offset[node],offset[node+1]):
                    end=dest[j]
                    if labelled[end]==UNSEEN:labelled[end]=start;q.append(end)
        sig=hashlib.sha256()
        for a,key in zip(ids,labelled):sig.update(struct.pack('<qq',a,ids[key]))
        result={'component_count':cc,'partition_sha256_sorted_typed_vertex_min_member':sig.hexdigest()}
        if rep[label]!=result:raise ValueError('independent BFS partition mismatch')
        checked[label]=result
    return dict(algorithm='independent breadth first traversal of CSR, independent E7 to E5 conversion',source_sha256=src,typed_vertices=len(ids),edges=len(u),collapsed=sum(flag),exactly_checked_partitions=checked,native=False)
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('db',type=Path);p.add_argument('report',type=Path);p.add_argument('out',type=Path);a=p.parse_args();a.out.write_text(json.dumps(bfs_verify(a.db,a.report),indent=2,sort_keys=True)+'\n')
