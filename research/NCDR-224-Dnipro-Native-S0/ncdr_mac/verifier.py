"""Independent physical-order readback. No primary reader import or cached state."""
import hashlib,os,stat,zlib
from pathlib import Path

def _fingerprint(f):
    f.seek(0)
    h = hashlib.sha256()
    for chunk in iter(lambda:f.read(524288), b""):
        h.update(chunk)
    return h.hexdigest()

def verify(path,block_id=None):
    p = Path(path).expanduser()
    st = p.stat()
    if not stat.S_ISREG(st.st_mode) or not 114<=st.st_size<2**32:
        raise ValueError("invalid input type or length")
    errors = []
    with p.open("rb") as f:
        before = _fingerprint(f)
        f.seek(0)
        header = f.read(114)
        n = int.from_bytes(header[-2:],"little")
        if not n or header[:13]!=b"(*$SIEMENS&^)" or n!=int.from_bytes(header[86:90],"little"):
            raise ValueError("invalid MP0 header")
        if block_id is not None and (type(block_id) is not int or not 0<=block_id<n):
            raise ValueError("block outside directory")
        cursor = 114+n*28
        if cursor>st.st_size:
            raise ValueError("truncated block table")
        records = []
        for i in range(n):
            row = f.read(24)
            if len(row)!=24:
                raise ValueError("short index")
            records.append((int.from_bytes(row[16:20],"little"),i,
                            int.from_bytes(row[22:],"little"),int.from_bytes(row[20:22],"little")))
        checked, selected = 0,None
        for start,i,packed,expected in sorted(records):
            safe = start==cursor and packed>0 and expected>0 and start+packed<=st.st_size
            cursor = max(cursor,start+packed)
            if not safe:
                errors.append([i,"invalid physical coverage"])
                continue
            if block_id is not None and i!=block_id:
                continue
            f.seek(start)
            decoder = zlib.decompressobj()
            remaining = packed
            actual = 0
            digest = hashlib.sha256()
            try:
                while remaining:
                    chunk = f.read(min(4096,remaining))
                    if not chunk or decoder.eof:
                        raise ValueError("short or trailing stream")
                    remaining -= len(chunk)
                    data = decoder.decompress(chunk,expected-actual+1)
                    actual += len(data)
                    if actual>expected or decoder.unused_data or decoder.unconsumed_tail:
                        raise ValueError("expansion or padding violation")
                    digest.update(data)
                if actual!=expected or not decoder.eof:
                    raise ValueError("incomplete stream")
                if i==block_id:
                    selected=digest.hexdigest()
                checked += 1
            except (ValueError,zlib.error) as exc:
                errors.append([i,str(exc)])
        if cursor!=st.st_size:
            errors.append([None,"end of payload mismatch"])
        after = _fingerprint(f)
        if before!=after or not os.path.samestat(st,p.stat()) or not os.path.samestat(st,os.fstat(f.fileno())):
            errors.append([None,"input changed"])
        return dict(ok=not errors,sha256=before,sha256_after=after,block_count=n,checked=checked,
                    errors=errors,raw_sha256=selected,scope="physical coverage and bounded zlib only")
