#!/usr/bin/env python3
"""Compare legacy contiguous receipt size against newly sharded evidence."""
from argparse import ArgumentParser
import json
from pathlib import Path
import platform
import zlib

from large_mp0_008 import ARTIFACT_MAX, MANIFEST, RECEIPT, context


def receipt_size(c,out):
    manifest=c.strict(c.ordinary(out/MANIFEST,64*1024))
    artifacts=manifest["artifacts"]
    proof=c.strict(c.ordinary(out/RECEIPT,ARTIFACT_MAX,artifacts[RECEIPT]["sha256"]))
    proof["records"]=[]
    shards=[]
    for name in sorted(artifacts):
        if name.startswith("private/rows-"):
            b=c.ordinary(out/name,ARTIFACT_MAX,artifacts[name]["sha256"])
            proof["records"].extend(c.strict(b))
            shards.append(len(b))
    return dict(legacy_input_cap=16*2**20,source_bytes=manifest["source_bytes"],
                per_artifact_cap=ARTIFACT_MAX,legacy_single_pretty_witness_bytes=len(c.pretty(proof)),
                new_shard_count=len(shards),new_shard_max_bytes=max(shards),new_shard_total_bytes=sum(shards))


def main():
    p=ArgumentParser(description=__doc__)
    p.add_argument("--repo",type=Path,required=True)
    p.add_argument("--kryvyi-rih",type=Path,required=True)
    p.add_argument("--dnipro",type=Path,required=True)
    a=p.parse_args()
    c,_=context(a.repo)
    print(json.dumps(dict(scope="size-dependent laboratory glue; not an MP0 container-format limit",
        python=platform.python_version(),zlib_runtime=zlib.ZLIB_RUNTIME_VERSION,
        cities={"kryvyi-rih":receipt_size(c,a.kryvyi_rih),"dnipro":receipt_size(c,a.dnipro)}),
        sort_keys=True,indent=2))


if __name__=="__main__":
    main()
