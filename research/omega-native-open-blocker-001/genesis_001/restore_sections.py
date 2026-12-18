"""Restore pinned ROM section bytes for local isolated observation; never execute firmware."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
import json
import runpy

IMAGE='ed2f3546e83130e03e8e8ef713540417e56e4dd7eebd313cba1065408e4d7906'
DECODER='90f0d80ea6a2f686863de1e908ca66c0f44992645e00e99c90c489750ef7ce2b'
BASE=0x8c1f0000
TOC=17852192
INTEREST={'nk.exe','navigationrem.dll','naviMain.exe'.lower(),'rm_handler.dll','navidb.dll','coredll.dll','ole32.dll','filesys.exe','device.exe','cdfs.dll','cdpcore.dll','cdph_control.dll','gwes.exe'}

def sha(b):return sha256(b).hexdigest()

def check(q,msg):
    if not q:raise ValueError(msg)

def run(image,decoder,out):
    data=image.read_bytes()
    check(sha(data)==IMAGE and sha(decoder.read_bytes())==DECODER,'wrong image or decoder')
    expand=runpy.run_path(str(decoder))['ce_blocks']
    seen=set();rows=[];selected={};empty=0;counts=0
    def at(a,n):
        p=a-BASE
        check(n>=0 and 0<=p<=len(data)-n,'ROM extent')
        return data[p:p+n]
    for i in range(154):
        np,ep,op,_=unpack_from('<4I',data,TOC+32*i+16)
        name=at(np,80).split(b'\0',1)[0].decode('ascii')
        check(name==Path(name).name and name not in seen,'unsafe or duplicated ROM name')
        seen.add(name)
        n,=unpack_from('<H',at(ep,2));counts+=n
        for j in range(n):
            size,_,stored,address,runtime,flag=unpack_from('<6I',at(op+24*j,24))
            if not size or not stored:
                empty+=1;continue
            raw=at(address,stored if flag&0x2000 else min(stored,size))
            buf=expand(raw)[0][:size] if flag&0x2000 else raw
            rec=dict(module=name,section=j,runtime_va=runtime,materialized_size=len(buf),sha256=sha(buf))
            rows.append((rec,buf))
            if name.lower() in INTEREST:
                selected[name]=selected.get(name,0)+1
    check(counts==676 and len(rows)==674 and empty==2,'ROM section count differs')
    if out is not None:
        out.mkdir(mode=0o700)
        for rec,buf in rows:
            p=out/rec['module'];p.mkdir(exist_ok=True)
            with (p/('section_%d.bin'%rec['section'])).open('xb') as f:f.write(buf)
    digest=sha(json.dumps([r for r,_ in rows],sort_keys=True,separators=(',',':')).encode())
    return dict(scope='stock section restoration only, no boot/activation',
        rom_modules=len(seen),section_descriptors=counts,nonempty_sections=len(rows),empty_descriptors=empty,
        image_sha256=IMAGE,section_manifest_sha256=digest,selected_module_section_counts=selected,
        reset_or_live_board_confirmed=False,release='NO_GO')

if __name__=='__main__':
    p=ArgumentParser(description=__doc__);p.add_argument('addressed_image',type=Path);p.add_argument('decoder',type=Path);p.add_argument('--local-only-output',type=Path)
    a=p.parse_args()
    print(json.dumps(run(a.addressed_image,a.decoder,a.local_only_output),sort_keys=True,indent=2))
