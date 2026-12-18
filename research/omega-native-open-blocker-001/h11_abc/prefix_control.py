"""Read-only BeNeLux countercontrol: an RT prefix reaches an RL label without EOF glyph input."""
import argparse
from hashlib import file_digest
import json
from pathlib import Path
from struct import unpack_from

from audit_original_headers import ISOS, directory, entry, need, read
from audit_label_domains import pages, rows

CONTROLS = ((b"KARLSTAD",b"KAR",b"KARL IX:S GATA"),
            (b"\xd6STERSUND",b"GUSTAV ",b"GUSTAV III:S TORG"))


def control(iso):
    with iso.open("rb") as f:
        need(file_digest(f,"sha256").hexdigest()==ISOS["7184"],"not pinned BeNeLux")
        db=directory(f,directory(f,entry(read(f,32768,2048)[156:]))["DB"])
        abc=read(f,*db["BNL.ABC"])
        tail=abc[-1]
        cl={}
        for row in rows(f,db["BNLZ.CL"],44):
            name=row[4:40].split(b"\0",1)[0]
            if name in {c[0] for c in CONTROLS}:
                need(name not in cl,"duplicate CL control")
                cl[name],=unpack_from("<I",row,40)
        rt=b"".join(pages(f,db["BNLZ.RT"]))
        def node(start, i):
            return unpack_from("<BIBII",rt,start+14*i)
        targets={}
        for city,prefix,label in CONTROLS:
            g=94+cl[city]
            first,last,n=unpack_from("<III",rt,g)
            start=g+12
            need(n>0 and start+n*14<=len(rt),"RT group bounds")
            i=0
            for symbol in prefix:
                need(symbol!=tail,"input already contains terminal glyph")
                _,child,count,_,_=node(start,i)
                need(child+count<=n,"invalid child extent")
                matched=[j for j in range(child,child+count) if node(start,j)[0]==symbol]
                need(len(matched)==1,"missing unique prefix edge")
                i=matched[0]
            _,_,children,lo,names=node(start,i)
            need(children==0 and names==1 and first+lo<=last,"not a singleton leaf")
            targets[first+lo]=(city,prefix,label)
        out=[]
        for i,row in enumerate(rows(f,db["BNLZ.RL"],61)):
            if i in targets:
                city,prefix,label=targets[i]
                actual=row[7:53].split(b"\0",1)[0]
                need(label==actual and tail in actual and actual.startswith(prefix),
                     "unexpected RL leaf label")
                out.append({"city":city.decode("latin1"),"prefix":prefix.decode("ascii"),
                            "candidate":actual.decode("latin1"),"singleton_leaf":True})
        need(len(out)==len(CONTROLS),"missing RL leaf")
        return out


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("iso",type=Path)
    print(json.dumps(control(p.parse_args().iso),ensure_ascii=False,indent=2))
