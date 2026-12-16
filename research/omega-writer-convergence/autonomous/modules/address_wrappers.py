"""NCDx address physical envelope for explicitly synthetic logical fixtures."""
import argparse
from collections import Counter
import hashlib
import io
import json
from pathlib import Path
import struct
import sys
import zlib

KINDS=("rl","iof","il")
FIXED_BLOCK=3072
LAB_LIMIT=4*1024*1024


def envelope(chunks,logical,block,opaque):
    cursor=16+4*(len(chunks)+1)
    offsets=[cursor]
    for chunk in chunks:
        cursor+=len(chunk);offsets.append(cursor)
    return struct.pack("<4sIII",b"zip\1",block,logical,opaque)+struct.pack("<"+"I"*len(offsets),*offsets)+b"".join(chunks)


def wrap(logical):
    if not 94<=len(logical)<=LAB_LIMIT:
        raise ValueError("unsupported synthetic logical size")
    blocks=[zlib.compress(logical[i:i+FIXED_BLOCK],9) for i in range(0,len(logical),FIXED_BLOCK)]
    # Opaque original header word varies; zero is an explicit synthetic sentinel.
    return envelope(blocks,len(logical),FIXED_BLOCK,0)


def profile(paths):
    from src.readers.ncdx_container import read_index,iter_decoded_blocks
    reports=[]
    for p in paths:
        raw=p.read_bytes()
        f=io.BytesIO(raw)
        idx=read_index(f)
        # Decode every block through the independently implemented project reader.
        dat=hashlib.sha256()
        for _,b in iter_decoded_blocks(f,idx):dat.update(b)
        chunks=[raw[a:b] for a,b in zip(idx.offsets,idx.offsets[1:])]
        rebuilt=envelope(chunks,idx.logical_size_bytes,idx.block_size_bytes,idx.opaque_header_u32_le)
        if rebuilt!=raw:raise ValueError(f"precompressed reassembly differs for {p.name}")
        reports.append(dict(file=p.name,block_size=idx.block_size_bytes,blocks=idx.block_count,
            opaque_header_value=idx.opaque_header_u32_le,logical_size=idx.logical_size_bytes,
            physical_size=len(raw),physical_sha256=hashlib.sha256(raw).hexdigest(),
            logical_sha256=dat.hexdigest(),zlib_headers=dict(Counter(c[:2].hex() for c in chunks)),
            reassembly_byte_identical=True))
    return dict(status="ORIGINAL_PHYSICAL_ENVELOPES_VERIFIED",files=reports)


def emit(source, output):
    from src.readers.ncdx_container import decode_bytes
    from address_compiler import verify
    if not source.name.endswith(".SYNTHETIC_ONLY") or not output.name.endswith(".SYNTHETIC_WRAPPERS_ONLY"):
        raise ValueError("explicit synthetic directory labels required")
    meta=json.loads((source/"manifest.json").read_text())
    if meta.get("profile")!="SYNTHETIC_LOGICAL_ADDRESS_FIXTURE" or meta.get("production_ready") is not False or meta.get("not_for_media") is not True:
        raise ValueError("not a recognized non-driveable logical fixture")
    files={k:(source/(k+".logical.synthetic")).read_bytes() for k in (*KINDS,"parcel")}
    expected=[tuple(r) for r in meta["labels"]]
    checked=verify(files,expected)
    if checked["sha256"]!=meta["sha256"]:raise ValueError("logical hash mismatch")
    result={"status":"SYNTHETIC_ZIP_V1_WRAPPERS_VERIFIED","oem_address_search_verified":False,
            "not_for_media":True,"opaque_header_word":{"synthetic_value":0,"oem_semantics":"UNKNOWN"},"files":{}}
    wrappers={k:wrap(files[k]) for k in KINDS}
    assert all(decode_bytes(wrappers[k])[1]==files[k] for k in KINDS)
    output.mkdir()
    for k,wrapped in wrappers.items():
        name=k.upper()+".zip1.synthetic"
        p=output/name
        p.write_bytes(wrapped)
        idx,actual=decode_bytes(p.read_bytes())
        if actual!=files[k]:raise ValueError("physical readback differs")
        result["files"][k]=dict(name=name,blocks=idx.block_count,physical_size=len(wrapped),
            sha256=hashlib.sha256(wrapped).hexdigest(),logical_sha256=checked["sha256"][k])
    (output/"manifest.json").write_text(json.dumps(result,indent=2)+"\n")
    return result


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--historical-checkout",type=Path,required=True)
    sp=ap.add_subparsers(dest="mode",required=True)
    p=sp.add_parser("profile");p.add_argument("files",type=Path,nargs="+")
    p=sp.add_parser("emit");p.add_argument("source",type=Path);p.add_argument("output",type=Path)
    a=ap.parse_args()
    sys.path.insert(0,str(a.historical_checkout.resolve(strict=True)))
    r=profile(a.files) if a.mode=="profile" else emit(a.source,a.output)
    print(json.dumps(r,indent=2))

if __name__=="__main__":main()
