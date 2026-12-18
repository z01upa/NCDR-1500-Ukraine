"""Independent read-only control: ABC fields and raw RD storage coverage."""
from collections import Counter
from hashlib import file_digest,sha256
import json,sys
from pathlib import Path
from struct import unpack_from

from audit_original_headers import ISOS, directory, entry, need, read

def audit(code, path):
    with Path(path).open("rb") as f:
        need(file_digest(f,"sha256").hexdigest()==ISOS[code],"wrong ISO SHA256")
        pvd=read(f,32768,2048)
        db=directory(f,directory(f,entry(pvd[156:]))["DB"])
        types={n.rsplit(".",1)[-1]:ext for n,ext in db.items()}
        abc=read(f,*types["ABC"])
        a,b,c=unpack_from("<HII",abc,84)
        chars,tail=abc[94:-1],abc[-1]
        need((a,b,c)==(28,len(abc)-94,len(abc)-94),"unexpected envelope")
        need(chars and len(chars)==len(set(chars)) and 0 not in chars and tail not in chars,"unexpected table")
        off,size=types["RD"]
        rd=read(f,off,94)
        _,count,length=unpack_from("<HII",rd,84)
        need(length==size==94+60*count,"unexpected RD dimensions")
        stored=Counter()
        tail_records=0
        for i in range(0,count,65536):
            block=read(f,off+94+60*i,60*min(count-i,65536))
            for j in range(0,len(block),60):
                # Offsets match the established RD label span (36 bytes).
                name=block[j+24:j+60].split(b"\0",1)[0]
                stored.update(name)
                tail_records+=tail in name
        missing=set(stored)-set(chars)
        return {"file_bytes":len(abc),"visible_order_sha256":sha256(chars).hexdigest(),
                "visible_count":len(chars),"tail":tail,"rd_rows":count,"rd_records_with_tail":tail_records,
                "rd_storage_not_returned":sorted(missing),"rd_residual_is_terminal_only":missing=={tail},
                "digit_projection":bytes(x for x in chars if 48<=x<=57).decode(),
                "alnum_space_projection":bytes(x for x in chars if x==32 or 48<=x<=57 or 65<=x<=90).decode(),
                "space_in_visible_repertoire":32 in chars,
                "uppercase_projection":bytes(x for x in chars if 65<=x<=90).decode(),
                "changed_prefix_offsets":list(abc[:0])},abc[:94]

def main():
    inputs=dict(x.split("=",1) for x in sys.argv[1:])
    need(set(inputs)==set(ISOS) and len(sys.argv)==9,"eight exact original files required")
    results={k:audit(k,v) for k,v in sorted(inputs.items())}
    prefixes=[prefix for _,prefix in results.values()]
    changed=[i for i in range(94) if len({p[i] for p in prefixes})>1]
    print(json.dumps({"regions":{k:r for k,(r,_) in results.items()},"changed_prefix_offsets":changed},indent=2,sort_keys=True))

if __name__=="__main__":
    main()
