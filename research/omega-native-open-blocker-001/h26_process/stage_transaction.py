"""Stage a disabled H26 assembly from pinned bytes, without a disk image."""
from argparse import ArgumentParser
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import json
import os
import zipfile

BASE="ac8f15c97ded9b0adc4e5e8726d182858b004df7"
H23_SHA="b2a0f790a584129b45924071142719696759f57d522876998e97d28d616ddecc"
TYPES=("CL","CT","CTY","FEA","MP0","RD","RL","RT")

def need(ok,why):
    if not ok:
        raise ValueError(why)

def digest(raw):
    return sha256(raw).hexdigest()

def parse(raw):
    def unique(pairs):
        result=dict(pairs)
        need(len(result)==len(pairs),"duplicate property")
        return result
    return json.loads(raw,object_pairs_hook=unique)

def manifest(source, mp0, cross_raw, mp0_pin, cross_pin):
    need(digest(source)==H23_SHA,"not exact canonical H23")
    need(digest(mp0)==mp0_pin and mp0[:18]==b"(*$SIEMENS&^)NO_GO","integrated graph pin or marker")
    need(digest(cross_raw)==cross_pin,"new crosswalk file pin")
    cross=parse(cross_raw)
    st=cross["summary"]
    need(st["mp0_sha256"]==mp0_pin and st["logical_edges"]==114653 and st["release"]=="NO_GO",
         "crosswalk not bound to final MP0")
    identities=sha256(json.dumps(cross["records"],sort_keys=True,separators=(",",":")).encode()).hexdigest()
    need(identities==st["records_sha256"] and len(cross["records"])==114653,"crosswalk body inconsistent")
    with zipfile.ZipFile(BytesIO(source)) as z:
        receipt=parse(z.read("H23-MANIFEST.json"))
        inputs=receipt["resources"]
        need(set(inputs)==set(TYPES) and receipt["drivable"] is False and receipt["native_accepted"] is False,
             "old archive scope")
        records, files={},{}
        for key in TYPES:
            meta=inputs[key]
            name=meta["name"]
            old=z.read(name)
            need(name==Path(name).name and digest(old)==meta["physical_sha256"],"invalid resource inventory")
            new=mp0 if key=="MP0" else old
            if key=="MP0":
                need(mp0!=old and mp0[:86]==old[:86] and mp0[90:112]==old[90:112],"old graph or changed header")
            files[name]=new
            records[key]={"file":name,"sha256":digest(new),"bytes":len(new),
                          "reused_h23_bytes":key!="MP0","bound_to_mp0_sha256":mp0_pin}
        need(len(files)==len(TYPES),"repeated member name")
    report={"schema":"h26-disabled-lab-transaction-v1","base_commit":BASE,"h23_archive_sha256":H23_SHA,
            "resources":records,"new_crosswalk_file_sha256":cross_pin,
            "new_crosswalk_records_sha256":st["records_sha256"],"physical_files":len(files),
            "firmware_modified":False,"installable":False,"drivable":False,
            "native_accepted":False,"release":"NO_GO"}
    data=(json.dumps(report,sort_keys=True,indent=2)+"\n").encode()
    files["H26-LAB-MANIFEST.json"]=data
    return files,report

def stage(out, files):
    need(not out.exists() and not out.is_symlink(),"output directory already exists")
    out.mkdir(mode=0o700)
    try:
        for n,b in sorted(files.items()):
            with (out/n).open("xb") as f:
                f.write(b)
        need({p.name for p in out.iterdir()}==set(files) and
             all((out/n).read_bytes()==b for n,b in files.items()),"staging readback")
    except BaseException:
        for n in files:
            try:
                os.unlink(out/n)
            except FileNotFoundError:
                pass
        out.rmdir()
        raise

if __name__=="__main__":
    p=ArgumentParser(description=__doc__)
    for k in ("h23","mp0","crosswalk","out"):
        p.add_argument(k,type=Path)
    p.add_argument("--mp0-sha256",required=True)
    p.add_argument("--crosswalk-sha256",required=True)
    a=p.parse_args()
    files,report=manifest(a.h23.read_bytes(),a.mp0.read_bytes(),a.crosswalk.read_bytes(),
                          a.mp0_sha256,a.crosswalk_sha256)
    stage(a.out,files)
    print(json.dumps(report,sort_keys=True,indent=2))
