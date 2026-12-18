"""Narrow stock bitstream check on physical H23 CT/CL/RT/RL ZIP1 members."""
import argparse
import json
from pathlib import Path
import struct

from dual_pack import BASE, DeflateReader, LOGICAL_PINS, MANIFEST, NEW_ZIP, SUFFIX, need, require_digest, sha, wrap
from author_bitstream import unpack_zmember, vm_factory
from bitstream_audit import block_coordinates

def audit(out,modules,vm_source,table_set,run_all=False):
    m=json.loads((out/MANIFEST).read_text())
    need(m["base_commit"]==BASE and m["native_accepted"] is False and m["drivable"] is False
         and m["release"]=="NO_GO","H23 non-drivable manifest")
    new,dst,stack=vm_factory(modules,vm_source)
    rows={}
    with DeflateReader() as read:
        for k in table_set:
            meta=m["resources"][k]
            name=f"DUAL.NON_DRIVABLE.{SUFFIX[k]}"
            need(meta["name"]==name and not (out/name).is_symlink(),"unexpected staged resource path")
            b=(out/name).read_bytes()
            require_digest(b,meta["physical_sha256"],k)
            data,offsets,maximum=read.wrap_read(b)
            require_digest(data,LOGICAL_PINS[k],f"{k} logical")
            # Execute firmware leaves only over the precise output of the authorized H5 writer.
            need(wrap(data)==b,"different ZIP1 physical writer output")
            need((len(offsets)-1,maximum)==(meta["zip1_blocks"],meta["zip1_max_span"]),"physical index proof")
            _,span,logical,_=struct.unpack_from("<4sIII",b)
            physical_count=len(offsets)-1
            indexes=list(range(physical_count)) if run_all else sorted({0,physical_count-1})
            witnesses=[]
            for i in indexes:
                wire=b[offsets[i]:offsets[i+1]]
                extent=min(span,logical-i*span)
                # Input format is the reviewed H5 canonical wrapping, not arbitrary media.
                result=unpack_zmember(new,dst,stack,wire,extent)
                require_digest(data[i*span:i*span+extent],result["output_sha256"],f"{k} block {i}")
                start,blocks=block_coordinates(wire,extent)
                need(start==[r["symbol_bit"] for r in result["blocks"]],"symbol boundaries")
                cursor=0
                for got,w in zip(blocks,result["blocks"],strict=True):
                    cursor+=w["output_extent"]
                    need(got==(w["end_bit"],cursor,w["final"]),"EOB boundary")
                witnesses.append(dict(block=i,**result))
            rows[k]=dict(physical_block_count=physical_count,checked_block_count=len(indexes),
                         witnesses=witnesses)
    return dict(scope="stock DEFLATE leaves only, host-prepared payload; not stock table Open",results=rows,
                manifest_sha256=sha((out/MANIFEST).read_bytes()))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("out",type=Path)
    p.add_argument("modules",type=Path)
    p.add_argument("vm_source",type=Path)
    p.add_argument("--resource",action="append",choices=NEW_ZIP)
    p.add_argument("--all",action="store_true")
    a=p.parse_args()
    print(json.dumps(audit(a.out,a.modules,a.vm_source,dict.fromkeys(a.resource or NEW_ZIP),a.all),
                     sort_keys=True,indent=2))

if __name__=="__main__":
    main()
