"""Bind a known isolated relay to byte-identical resources, never to native acceptance."""
import argparse, hashlib, json
from pathlib import Path
from ncdr_mac.zip1 import decode_bytes

PIN='5af05b6ecfb3110255d0ea14b5696b6869dad7275b4f12c9d75f0d5622d99085'
def sha(b):return hashlib.sha256(b).hexdigest()
def qualify(raw,rd,cty):
    if sha(raw)!=PIN:return 'unconfirmed_trace'
    e=json.loads(raw)
    if (sha(rd),sha(cty))!=(e['rd_sha'],e['cty_sha']):return 'foreign_resource_revision'
    _,logical=decode_bytes(cty)
    for row in e['results']:
        for t,data in [('rd',rd),('cty',logical)]:
            for a in row[t]['reads']:
                off,size=a['offset'],a['size'];q=data[off:off+size]
                if len(q)!=size or sha(q)!=a['sha256']:return 'bad_record'
    return 'host_relay_only'

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('trace','old_rd','corrected_rd','cty'):p.add_argument(name,type=Path)
    a=p.parse_args()
    raw,old,rd,cty=[getattr(a,n).read_bytes() for n in ('trace','old_rd','corrected_rd','cty')]
    out={'corrected':qualify(raw,rd,cty),'old':qualify(raw,old,cty),
         'trace_tamper':qualify(raw+b'\n',rd,cty),
         'forged_native':qualify(json.dumps(dict(json.loads(raw),native=True)).encode(),rd,cty),
         'native_accepted':0}
    if list(out.values())!=['host_relay_only','foreign_resource_revision','unconfirmed_trace','unconfirmed_trace',0]:
        p.exit(2,'unexpected gate outcome\n')
    print(json.dumps(out,indent=2))
if __name__=='__main__':main()
