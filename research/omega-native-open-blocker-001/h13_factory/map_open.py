"""Pinned, offline controls for the graph/FEA opening boundary; never emit an ISO."""
import argparse
from hashlib import file_digest, sha256
import io
import itertools
import json
from pathlib import Path
import struct
import zipfile
import zlib

from audit_original_headers import ISOS, directory, entry, need, read

ROM_SHA="ed2f3546e83130e03e8e8ef713540417e56e4dd7eebd313cba1065408e4d7906"
PROFILE_SHA={
    "kharkiv":"fb7cf48803bdf46e1b896495904842e889693e57408d590c742b90b4c0e2ac1d",
    "greater":"b1acf45d4e04e9dc44ccbd62a81aeec403db69972fe87614363fa3ab56c8555c",
}
MAGIC=b"(*$SIEMENS&^)"
OLD=((1,2,3,4),(5,6,7),(8,9),(10,11,12,13))


def native_scale_keys(image):
    need(sha256(image).hexdigest()==ROM_SHA,"wrong ROM")
    # Stock NavigationRem .rdata: physical span and link addresses verified in O32.
    def table(base):
        physical=(0x8ccd7000-0x8c1f0000)+(base-0x10b4000)
        return tuple(struct.unpack_from("<I",image,physical+28*i)[0] for i in range(13))
    p,q,r=map(table,(0x10bfea0,0x10c000c,0x10c0178))
    need(p==q==r and len(set(p))==13 and all(k>0 and k%100==0 for k in p),
         "unexpected stock scale profile")
    return tuple(k//100 for k in p)


def fea(read_at, size, mode=3):
    head=read_at(0,100)
    n,=struct.unpack_from(">I",head,88)
    need(1<=n<=8,"descriptor count outside reviewed audit")
    need(mode==3,"only the observed mode-3 FEA layout is audited")
    base=100
    rows=read_at(base,76*n)
    levels=[]
    for level in range(n):
        start=76*level
        x,y,X,Y,dx,dy,nx,ny=struct.unpack_from(">8i",rows,start)
        keys_count,=struct.unpack_from(">I",rows,start+36)
        need(0<keys_count<=8 and x<X and y<Y and dx>0 and dy>0 and
             0<nx*ny<=500000 and nx>0 and ny>0,"invalid FEA extent/scale count")
        keys=struct.unpack_from(f">{keys_count}I",rows,start+40)
        catalog,=struct.unpack_from(">I",rows,start+72)
        end=catalog+10*(nx*ny+1)
        need(base+76*n<=catalog<end<=size,"FEA directory extent")
        entries=list(struct.iter_unpack(">IIH",read_at(catalog,end-catalog)))
        offsets=[i[0] for i in entries]
        need(end<=offsets[0]<=offsets[-1]<=size and entries[-1][1:]==(0,0),
             "invalid FEA sentinel")
        stored=[b-a for a,b in itertools.pairwise(offsets)]
        need(min(stored)>=0,"unordered FEA cell offsets")
        levels.append({
            "bounds":[x,y,X,Y],"grid":[nx,ny],"pitch":[dx,dy],"keys":list(keys),
            "directory_offset":catalog,"payload_end":offsets[-1],
            "max_logical":max(e[1] for e in entries[:-1]),"max_physical":max(stored),
        })
    declared=struct.unpack_from(">II",head,92)
    derived=tuple(max(level[k] for level in levels) for k in ("max_logical","max_physical"))
    return {"magic_match":head.startswith(MAGIC),"major_match":head[64:66]==b"08",
            "levels":levels,"declared_maxima":list(declared),"derived_maxima":list(derived),
            "maxima_match":declared==derived,"mode":mode}


def mp0(read_at,size):
    prefix=read_at(0,114)
    role,n,extent,x,y,X,Y,level,n16=struct.unpack_from("<HII4iHH",prefix,84)
    need(0<n==n16<32768 and x<X and y<Y,"unsupported graph count or bounds")
    start=114+28*n
    raw=read_at(114,24*n)
    reserve=read_at(114+24*n,4*n)
    need(start<size and not any(reserve),"unexpected MP0 reserve")
    desc=[struct.unpack_from("<IHH",raw,24*i+16) for i in range(n)]
    previous=start
    for a,logical,stored in sorted(desc):
        need(a==previous and logical>0 and stored>0 and a+stored<=size,"invalid graph payload span")
        previous=a+stored
    need(previous==size,"unexpected graph payload end")
    a,logical,stored=min(desc)
    packed=read_at(a,stored)
    dec=zlib.decompressobj()
    record=dec.decompress(packed,logical+1)
    need(len(record)==logical and dec.eof and not dec.unused_data and not dec.unconsumed_tail,
         "first physical graph payload not exact zlib")
    # Scope: role/extent formulation evidenced structurally; no new native claim for +84/+90.
    detached=struct.pack("<HII",7,n,size-start)
    return {"role":role,"declared_payload_extent":extent,"computed_payload_extent":size-start,
            "structural_fields_match":prefix[84:94]==detached,
            "bounds":[x,y,X,Y],"count":n,"level_wire":level,"first_parcel_logical":len(record),
            "first_parcel_physical":stored}


def profile(profile_id,path):
    need(path.stat().st_size<=8*1024*1024,"oversized H6 profile")
    data=path.read_bytes()
    need(sha256(data).hexdigest()==PROFILE_SHA[profile_id],"wrong H6 profile")
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        manifest=json.loads(z.read("H6-MANIFEST.json"))
        return [z.read(manifest["resources"][k]["path"]) for k in ("MP0","FEA")]


def as_reader(data):
    def get(o,n):
        need(0<=n and 0<=o<=len(data)-n,"invalid file read")
        return data[o:o+n]
    return get


def scale_overlay(data,keys):
    """Map the reviewed laboratory 1-based ordinals to ROM request keys, not new LOD policy."""
    need(len(keys)==13 and len(set(keys))==13 and all(type(k) is int and 13<k<=0xffffffff for k in keys),
         "invalid request key namespace")
    summary=fea(as_reader(data),len(data))
    need(not summary["magic_match"] and not summary["major_match"] and data[:88]==bytes(88),
         "not the disabled author profile")
    need(tuple(tuple(x["keys"]) for x in summary["levels"])==OLD and summary["maxima_match"],
         "wrong authored layout or scale slots")
    out=bytearray(data)
    for level,slots in enumerate(OLD):
        struct.pack_into(f">{len(slots)}I",out,100+76*level+40,*(keys[i-1] for i in slots))
    return bytes(out)


def original(identifier,path):
    with path.open("rb") as f:
        need(file_digest(f,"sha256").hexdigest()==ISOS[identifier],"wrong ISO")
        root=directory(f,entry(read(f,32768,2048)[156:]))
        db=directory(f,root["DB"])
        ext={name.rsplit(".",1)[-1]:span for name,span in db.items()}
        mode=read(f,*db["ZONE.CFG"]).split()[-1][15]-ord("0")
        def logical(kind):
            base,size=ext[kind]
            def getter(o,n):
                need(0<=n and 0<=o<=size-n,"resource read outside extent")
                return read(f,base+o,n)
            return getter,size
        geometry={}
        for kind in ("MP0","MG1","MG2","MG3"):
            getter,_=logical(kind)
            gx,gy,gX,gY,level,n16=struct.unpack("<4iHH",getter(94,20))
            expected,=struct.unpack("<I",getter(86,4))
            geometry[kind]={"bounds":[gx,gy,gX,gY],"level":level,
                            "count":n16,"count_matches_86":n16==expected}
        return {"fea":fea(*logical("FEA"),mode),"mp0":mp0(*logical("MP0")),
                "graph_headers":geometry}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--rom",type=Path,required=True)
    p.add_argument("--original",action="append",default=[],metavar="ID=ISO")
    p.add_argument("--profile",action="append",default=[],metavar="ID=H6")
    p.add_argument("--write-lab-directory",type=Path,help="optional existing directory for disabled .fealab output only")
    a=p.parse_args()
    keys=native_scale_keys(a.rom.read_bytes())
    originals={}
    for arg in a.original:
        k,v=arg.split("=",1)
        originals[k]=original(k,Path(v))
    authored={}
    for arg in a.profile:
        k,v=arg.split("=",1)
        m,data=profile(k,Path(v))
        before=fea(as_reader(data),len(data))
        replacement=scale_overlay(data,keys)
        after=fea(as_reader(replacement),len(replacement))
        allowed={i for level,slots in enumerate(OLD) for i in
                 range(100+76*level+40,100+76*level+40+4*len(slots))}
        changes=sum(a!=b for a,b in zip(data,replacement,strict=True))
        need(all(a==b or i in allowed for i,(a,b) in enumerate(zip(data,replacement,strict=True))),
             "change outside active scale words")
        def matches(summary):
            active=[key for l in summary["levels"] for key in l["keys"]]
            return sum(active.count(key)==1 for key in keys)
        need(matches(before)==0 and matches(after)==13,"unexpected key match count")
        if a.write_lab_directory is not None:
            with (a.write_lab_directory / (k+".NON_DRIVABLE.fealab")).open("xb") as output:
                output.write(replacement)
        authored[k]={"before":before,"after":after,"selector_keys_before":matches(before),
                     "selector_keys_after":matches(after),"changed_bytes":changes,
                     "overlay_sha256":sha256(replacement).hexdigest(),
                     "mp0":mp0(as_reader(m),len(m))}
    print(json.dumps({"release":"NO_GO","native_accepted":False,"stock_request_keys":keys,
                      "originals":originals,"author_controls":authored},indent=2))


if __name__=="__main__":
    main()
