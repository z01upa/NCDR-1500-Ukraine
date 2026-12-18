"""Read-only bounded check of immediate resource opens and two selectable vtable slots."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
from struct import unpack_from

ROM_SHA="ed2f3546e83130e03e8e8ef713540417e56e4dd7eebd313cba1065408e4d7906"
TEXT_SHA="26bc4d4cbc30118e1a5d671231ecd2b562f72f3b796ed5841b7d1ee3e5692d8d"
DECODER_SHA="90f0d80ea6a2f686863de1e908ca66c0f44992645e00e99c90c489750ef7ce2b"
ROM_BASE=0x8c1f0000
TEXT_BASE=0x11b1000
RDATA_BASE=0x11c4000


def audit(path, decoder):
    rom=path.read_bytes()
    if sha256(rom).hexdigest()!=ROM_SHA:
        raise ValueError("unexpected addressed ROM")
    if sha256(decoder.read_bytes()).hexdigest()!=DECODER_SHA:
        raise ValueError("unexpected section decoder")
    a=0x8cbb8000-ROM_BASE
    text=rom[a:a+0x12378]
    if sha256(text).hexdigest()!=TEXT_SHA:
        raise ValueError("unexpected NaviDB .text")
    rdata=0x8cbcb000-ROM_BASE
    opens=[]
    for i in range(0,len(text)-18,2):
        w,=unpack_from("<H",text,i)
        if (w & 0xff00)!=0xd000:  # MOV.L @(disp,PC), r0
            continue
        pc=TEXT_BASE+i
        literal=((pc+4)&~3)+4*(w&0xff)-TEXT_BASE
        if literal+4>len(text) or unpack_from("<I",text,literal)[0]!=0x11b9ec8:
            continue
        window=tuple(unpack_from("<8H",text,i+2))
        try:
            j=window.index(0x400b)  # JSR @r0
        except ValueError as exc:
            raise ValueError("unclassified open reference") from exc
        if j==0 or (window[j-1]&0xff00)!=0xe500:
            raise ValueError("unclassified selector")
        opens.append({"call":hex(pc+2+2*j),"selector":window[j-1]&0xff})
    d=0x8c6ee404-ROM_BASE
    data=runpy.run_path(str(decoder))["ce_blocks"](rom[d:d+0xa6b])[0]
    selectors={}
    for i in sorted({row["selector"] for row in opens}):
        at=0x2c4+8*i
        mode, raw=unpack_from("<I4s",data,at)
        selectors[str(i)]={"mode":mode,"extension":raw.split(b"\0")[0].decode("ascii")}
    if selectors.get("0")!={"mode":4,"extension":"abc"}:
        raise ValueError("wrong decoded ABC selector")
    tables={}
    for label,vtable,want in (("city",0x11c4b44,0x11b3758),("road",0x11c4ee4,0x11c0224)):
        selected,=unpack_from("<I",rom,rdata+vtable+0x18-RDATA_BASE)
        if selected!=want:
            raise ValueError("wrong selectable endpoint")
        tables[label]={"table":hex(vtable),"slot_0x18":hex(selected)}
    return {"scope":"NaviDB uncompressed .text; MOV.L r0 with local JSR and immediate r5",
            "opens":opens,"selectors":selectors,"selectable_tables":tables}


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("addressed_rom",type=Path)
    p.add_argument("decoder",type=Path)
    a=p.parse_args()
    print(json.dumps(audit(a.addressed_rom,a.decoder),indent=2))
