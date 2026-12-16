"""Read-only S4/S5 corpus comparison: accepts degree 8 for diagnosis, never writes MP0."""
import argparse,collections,hashlib,json,struct
from pathlib import Path
from ncdr_mac.native_container import parts,inflate
from stock8 import verify
def examine(path):
    data=path if isinstance(path,bytes) else path.read_bytes()
    _, rows, _, streams=parts(data)
    counts=collections.Counter(); rejected={}; degree8=[]
    for i,(r,z) in enumerate(zip(rows,streams,strict=True)):
        try:raw=inflate(z,r[5]); summary=verify(raw)
        except ValueError as e:rejected[i]=str(e); continue
        if summary['degree8_slots']:degree8.append([i,summary['degree8_slots']])
        for key in ('declared_slots','decoded_heads','checked_edges'):counts[key]+=summary[key]
        counts['validated_parcels']+=1
    return dict(sha256=hashlib.sha256(data).hexdigest(),parcels=len(rows),validated=dict(counts),
                degree8=degree8,rejects=rejected,max_unpacked=max(r[5] for r in rows))
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('files',type=Path,nargs='+')
    for f in p.parse_args().files:
        print(json.dumps(dict(file=f.name,**examine(f))),flush=True)
if __name__=='__main__':main()
