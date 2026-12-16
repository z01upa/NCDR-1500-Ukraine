"""Two ephemeral structural assemblies from prepared inputs, not raw map data."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import sys

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('legacy','global_address','prefix','rd','index','audit','historical'):
        p.add_argument(k,type=Path)
    a=p.parse_args()
    if not sys.flags.isolated or not sys.flags.no_site or not sys.dont_write_bytecode:
        p.error('use python3 -I -S -B')
    runpy.run_path(str(Path(__file__).with_name('verify.py')))['checked']()
    import stage_address as v2
    pin=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
    if pin(a.legacy/'SINGLE_REVISION.json')!='61aa98d166bfbd8f2af3417f381f679dfafefd8213e8414ec63b632979110ee0':
        raise ValueError('different legacy receipt')
    if pin(a.historical/'RECEIPT.json')!='fabbaeb0f35fab015d4872b8e548f4d44fe1fc13ce0cd9f66333b165b271c388':
        raise ValueError('different historical receipt')
    i,ref=v2.read(a.index),v2.read(a.audit)
    v2.verify(a.historical,i,ref)
    with TemporaryDirectory() as d:
        receipts=[]
        for attempt in range(2):
            target=Path(d)/('Restaged'+str(attempt)+v2.SUFFIX)
            opts=SimpleNamespace(base=a.legacy,global_address=a.global_address,prefix=a.prefix,rd=a.rd,dest=target)
            receipts.append(v2.stage(opts,i,ref))
            if set(x.name for x in target.iterdir())!=v2.KEYS:
                raise ValueError('incomplete output')
            for name in v2.KEYS:
                if (target/name).read_bytes()!=(a.historical/name).read_bytes():
                    raise ValueError('historical byte mismatch: '+name)
        if receipts[0]!=receipts[1]:raise ValueError('different results')
        for legacy_name,current_name in [(v2.MP0,v2.MP0),(v2.CFG,v2.CFG),('CTY.lab',v2.ADDRESS['CTY'])]:
            if (a.legacy/legacy_name).read_bytes()!=(a.historical/current_name).read_bytes():
                raise ValueError('legacy byte mismatch')
    print(json.dumps(dict(legacy=3,structural=8,independent_restages=2,payloads_byte_equal=8,
                          shared_legacy_byte_equal=3,receipt_identical=True,source_compilation=False,
                          native=0,status='NO_GO'),indent=2))

if __name__=='__main__':main()
