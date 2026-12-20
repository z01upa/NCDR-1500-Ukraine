"""Inspect publisher-issued WinCE compiler controls without writing or executing images."""
import argparse
import binascii
import collections
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
from provider_sdk_inputs_022 import NO, reference, show

NETBSD = "dadede6f0294c5ff4515161d1983fd956073d91c"
PINS = {"SH3": ("fe1c68f1639e6971408f158381d70092c71750cc",
                "ac032bb0618969fc72960a7b5bceab96991f7b2ddad70705aaf2718ce13ff0ba",0x1a2),
        "SH4": ("7a1df8b2bcb62e2f78316124ed63cdbb441961cf",
                "171b21bcdef3764bbd3de73cc173cabb7d78c39ce6fbfeb4af02fa7bb2ce4c74",0x1a6)}
TEMPLATES = {"vc6.SH3": "5991920a177b18704aaa6f6591e208c0a81f5f1f",
             "vc6.SH4": "55f2262afdc6f27f4059261973ad65c32d6e9ff4",
             "evc3.SH4":"7a794c0da1aef07297925a46f10428380737849c"}

def check(ok,message):
    if not ok: raise ValueError(message)

def gitblob(b):
    return hashlib.sha1(b"blob "+str(len(b)).encode("ascii")+b"\0"+b).hexdigest()

def decode(text,model):
    pin,expected,machine=PINS[model]
    check(gitblob(text)==pin,"wrong original uuencoded input")
    lines=text.splitlines()
    check(lines[0]==("begin 644 binary/"+model+"/hpcboot.exe").encode() and
          lines[-1]==b"end","wrong uuencode envelope")
    image=b"".join(binascii.a2b_uu(line) for line in lines[1:-1])
    check(hashlib.sha256(image).hexdigest()==expected,"image SHA-256 disagrees")
    return image

def control(base, inputs):
    m,exp=reference(base)
    out={}; kimports=[]
    for model,(_pin,digest,machine) in PINS.items():
        b=decode(inputs[model],model)
        # Independent, installed magic recognizer; stdin only. No image execution.
        magic=subprocess.run(["file","-b","-"],input=b,capture_output=True,
                             timeout=10,check=True).stdout.decode("ascii").strip()
        check(model in magic and "2.11" in magic and "PE32" in magic,"system file identification")
        p=m.ParsedPE(b); imports=p.imports(); classified=m.classify(b,exp)
        check((p.machine,p.width,p.subsystem,p.subsystem_version)==(machine,4,9,(2,11)),
              "PE fields changed")
        check(not classified["passes_static_probe_contract"] and len(imports)==136,"wrong-client control")
        kimports.append(imports)
        out[model]={"sha256":digest,"bytes":len(b),"machine_hex":hex(machine),"subsystem":"WINDOWS_CE_GUI",
                    "minimum_subsystem":[2,11],"sections":len(p.sec),"import_count":len(imports),
                    "imports_by_library":dict(sorted(collections.Counter(row[0] for row in imports).items())),
                    "imports_by_form":dict(sorted(collections.Counter(row[1] for row in imports).items())),
                    "file_agrees_with_pe_fields":True,"passes_frozen_probe_contract":False,
                    "hold_reasons":classified["static_limitations"]}
    check(kimports[0]==kimports[1],"different import sets")
    templates={}
    for key,pin in TEMPLATES.items():
        b=inputs[key]; check(gitblob(b)==pin,"wrong SDK project control")
        lines=b.decode("ascii").splitlines()
        driver=next(s.partition("=")[2] for s in lines if s.startswith("CPP="))
        copts=next(s for s in lines if s.startswith("# ADD CPP "))
        lopts=next(s for s in lines if s.startswith("# ADD LINK32 "))
        qsh4=bool(re.search(r"(?:^|\s)/Qsh4(?:$|\s)",copts,re.I))
        machine=re.search(r"/machine:(SH[34])\b",lopts,re.I).group(1).upper()
        check(driver=="shcl.exe" and machine==key[-3:] and qsh4==(machine=="SH4"),
              "documented target selection changed")
        templates[key]={"driver":driver,"qsh4":qsh4,"link_machine":machine,
                        "git_blob":pin,"sha256":hashlib.sha256(b).hexdigest()}
    return dict(schema="omega022.sdk-public-compiler-controls.v1",netbsd_revision=NETBSD,
                image_controls=out, identical_import_tuples=True, historical_project_templates=templates,
                images_executed=False, sdk_obtained=False, real_oem_file_read=False, release=NO)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--base",required=True,type=Path)
    p.add_argument("--netbsd",required=True,type=Path,help="NetBSD/src checkout at pinned revision")
    a=p.parse_args(); n=a.netbsd/"sys/arch/hpc/stand"
    inputs={k:(n/"binary"/k/"hpcboot.exe.uue").read_bytes() for k in PINS}
    for k in TEMPLATES:
        v,model=k.split(".")
        inputs[k]=(n/"dspgen"/("tmpl."+v)/("application."+model+"Release")).read_bytes()
    print(show(control(a.base,inputs)),end="")
if __name__=="__main__":
    try: main()
    except (ValueError,OSError,subprocess.SubprocessError,struct.error) as e:sys.exit("HOLD: "+str(e))
