"""Genesis metadata census: SHA-pinned read-only OEM ISOs or existing 7z volumes.

Only aggregate/projection evidence to stdout. No resource writing, no ISO
modification, no stock execution or claim of runtime registration.
"""
import argparse
import ctypes as C
import ctypes.util
import hashlib
import json
import os
import re
import shutil
import struct
import tempfile
import zlib
from pathlib import Path

ISOS = {
    "7178": "6018955b273fb83966e38937f7b5eb84c37072b5e16fb21f62c5335774800811",
    "7182": "7e12d7e15ea10bcd82391eb4367f0e6a9861cdc200557c8d80fa099fdae83a28",
    "7183": "f905ec9bbb96dd6c8d7701d394aadc180f04604a5f1c801d976229387fccbbb6",
    "7184": "0f56bef3998e31d51461ad58baf7f259e242fb40dbbf4c17c8616122b21341dd",
    "7185": "ac013b7717698b96147b6c339ef7d75ae61738be0d366a5bd9baf5f8f22ab119",
    "7186": "58859ac41d4668cc5bb93cbe007881f3ac2bc1a11177ce8f52648c0ce64a996c",
    "7187": "9618e4f43a4954a69084075e26429bf5aa999b77c40b3c4ad1a0dd970683e2e7",
    "7188": "295d5c512eaba4dc8650abe24077bb3281fa0c15d7fd9ddb8f9d7ffa3d5263fb",
}

def need(ok, why):
    if not ok:
        raise ValueError(why)

def read(f, at, size):
    need(size >= 0 and at >= 0, "negative extent")
    f.seek(at); b=f.read(size)
    need(len(b)==size,"short extent")
    return b

def ir(r):
    need(len(r)>=34 and r[32]+33<=len(r), "invalid ISO record")
    x,y=struct.unpack_from("<I4xI",r,2)
    need((x,y)==struct.unpack_from(">I4xI",r,6), "ISO endian replicas disagree")
    return x*2048,y

def directory(f, extent):
    need(0<extent[1]<=1048576,"directory extent")
    raw=read(f,*extent); k=0; out={}
    while k<len(raw):
        n=raw[k]
        if not n:
            k=(k//2048+1)*2048;continue
        r=raw[k:k+n];k+=n
        name=r[33:33+r[32]]
        if name in (b"\0",b"\1"):
            continue
        name=name.decode("ascii").split(";",1)[0]
        need(name not in out,"duplicate ISO entry")
        out[name]=ir(r)
    return out

def header(f, at, length):
    h=read(f,at,min(114,length))
    if h[:4]!=b"zip\1":
        return h,length
    chunk,logical=struct.unpack_from("<II",h,4)
    need(114<=chunk<=65536 and 94<=logical<=512*1024*1024,"bad ZIP1 framing")
    p,q=struct.unpack_from("<II",h,16)
    need(p==16+4*((logical+chunk-1)//chunk+1) and p<q<=length and q-p<=chunk*2, "bad ZIP1 first page")
    raw=read(f,at+p,q-p)
    n=min(chunk,logical)
    if len(raw)!=n:
        z=zlib.decompressobj();raw=z.decompress(raw,n+1)
        need(z.eof and not z.unconsumed_tail and not z.unused_data,"ZIP1 page boundary")
    need(len(raw)==n,"ZIP1 page length")
    return raw[:114],logical

def load(path,id_no):
    with path.open("rb") as f:
        need(hashlib.file_digest(f,"sha256").hexdigest()==ISOS[id_no],"not the known original ISO")
        pvd=read(f,32768,2048)
        need(pvd[:7]==b"\1CD001\1","PVD")
        root=directory(f,ir(pvd[156:190]))
        db=directory(f,root["DB"])
        toc=read(f,*root["CDROM.TOC"]); zone=read(f,*db["ZONE.CFG"])
        need(len(toc)<=4096 and len(zone)<=1024,"unexpected metadata bounds")
        resources={}
        for name,(at,size) in db.items():
            if name.endswith(".CFG"):
                continue
            ext=name.rsplit(".",1)[1]
            need(ext not in resources,"duplicate resource type")
            raw,logical=header(f,at,size)
            resources[ext]=(name,raw,logical)
        abc_name=next(name for name in db if name.endswith(".ABC"))
    with path.open("rb") as sf:
        abc_raw=read(sf,*db[abc_name])
    return toc,zone,resources,abc_raw

def zproj(z):
    m=re.fullmatch(rb"([a-z]+)\s*=\s*(\d+\.\d+/DB)\s+(\d+)\s+(\d+)\s+([0-9]{50})\s*",z)
    need(m is not None,"zone format")
    return m.groups()

def tocview(t):
    pairs={}
    for s in t.splitlines():
        if b":" not in s:continue
        key,value=s.split(b":",1)
        key=key.strip()
        need(key not in pairs,"TOC duplicate")
        pairs[key]=value.strip()
    return pairs

def pfx(h,i):
    return h[i:i+16].split(b"\0",1)[0]

def tuple4(e):
    return [pfx(e[1],i).decode("ascii",errors="backslashreplace") for i in (32,48,64)]

def links(t,z,rs):
    area=t[b"Area"]; version=t[b"Version"]; stem,_,_,seq,_=z
    db=t[b"db"].split(b"(",1)[0].strip().upper()
    expected=db+version.replace(b".",b"",2)
    a=rs["ABC"]
    g=rs["MP0"]
    return {
        "zone_stem_vs_toc_db":stem==db.lower(),
        "volume_vs_zone_serial_suffix":seq[-4:]==t[b"Volume"].removeprefix(b"CD_"),
        "abc_stem_vs_toc_db":a[0].removesuffix(".ABC").encode()==db,
        "mp0_stem_vs_toc_db":g[0].removesuffix(".MP0").removesuffix("Z").encode()==db,
        "abc_edition48_vs_toc":pfx(a[1],48)==expected,
        "mp0_edition48_vs_toc":pfx(g[1],48)==expected,
        "abc_mp0_format64_same":pfx(a[1],64)==pfx(g[1],64),
    }

def parse_evidence(id_no, inp):
    t,z,rs,_=inp
    z=zproj(z);t=tocview(t)
    fields=links(t,z,rs)
    a=rs["ABC"]; g=rs["MP0"]
    role, count, payload = struct.unpack_from("<HII",g[1],84)
    abc_role,abc_n,abc_l=struct.unpack_from("<HII",a[1],84)
    db=t[b"db"].split(b"(",1)[0].strip().upper()
    expected=db+t[b"Version"].replace(b".",b"",2)
    need(all(fields.values()),"stock TOC-db metadata mismatch")
    need(sum(pfx(e[1],48)==expected for e in rs.values())==21 and pfx(rs["FEA"][1],48)!=expected,"stock format family or edition projection drift")
    need((role,abc_role)==(7,28) and g[2]==114+28*count+payload and a[2]==94+abc_n==94+abc_l,"wire extent mismatch")
    v=dict(toc_db_code=db.decode(),toc_area_is_db_code=t[b"Area"]==db,id=id_no,iso_sha256=ISOS[id_no],toc_volume=t[b"Volume"].decode(),toc_area=t[b"Area"].decode(),
           toc_version=t[b"Version"].decode(),
           zone_stem=z[0].decode(),zone_descriptor=z[1].decode(),zone_mask_length=len(z[4]),
           rgb={"mp0_format32":pfx(g[1],32).decode(),"mp0_format64":pfx(g[1],64).decode(),
           "abc_format64":pfx(a[1],64).decode(),"label48_same":pfx(a[1],48)==pfx(g[1],48)},
           edition_rules=fields,mp0={"role84":role,"count86":count,
           "physical_payload90":payload,"extent_identity":g[2]==114+28*count+payload},
           abc={"role84":abc_role,"length86":abc_n,"length90":abc_l,"extent_identity":a[2]==94+abc_n==94+abc_l},
           resource_projections={ext:{"same_label32_as_mp0":pfx(e[1],32)==pfx(g[1],32),
               "same_edition48_as_mp0":pfx(e[1],48)==pfx(g[1],48),
               "same_format64_as_mp0":pfx(e[1],64)==pfx(g[1],64),
               "format64_projected":tuple4(e)[2]}
               for ext,e in sorted(rs.items())})
    return t,z,rs,v

def multisplit(parts,output):
    """Temporarily concatenate transport pieces, then read the untouched ISO."""
    library=ctypes.util.find_library("archive")
    need(library is not None,"libarchive is required for split input")
    a=C.CDLL(library)
    Z=C.c_void_p; S=C.c_char_p; LL=C.c_ssize_t
    signatures=(
        ("archive_read_new",Z,()),("archive_read_support_format_7zip",C.c_int,(Z,)),
        ("archive_read_support_filter_all",C.c_int,(Z,)),
        ("archive_read_open_filename",C.c_int,(Z,S,C.c_size_t)),
        ("archive_read_next_header",C.c_int,(Z,C.POINTER(Z))),
        ("archive_entry_pathname",S,(Z,)),("archive_read_data",LL,(Z,Z,C.c_size_t)),
        ("archive_read_free",C.c_int,(Z,)),
    )
    for f,r,params in signatures:
        fn=getattr(a,f);fn.restype=r;fn.argtypes=params
    transport=output.with_suffix(".transport.7z")
    with transport.open("xb") as f:
        for part in parts:
            with part.open("rb") as p:
                shutil.copyfileobj(p,f,1024*1024)
    x=a.archive_read_new(); entry=Z()
    try:
        need(a.archive_read_support_filter_all(x)==0 and a.archive_read_support_format_7zip(x)==0,"archive setup")
        need(a.archive_read_open_filename(x,os.fsencode(transport),262144)==0,"cannot open split 7z")
        need(a.archive_read_next_header(x,C.byref(entry))==0,"cannot open first 7z entry")
        name=a.archive_entry_pathname(entry)
        need(name and name.lower().endswith(b".iso"),"not ISO archive")
        buf=C.create_string_buffer(1024*1024)
        with output.open("xb") as f:
            while True:
                n=a.archive_read_data(x,buf,len(buf))
                need(n>=0,"cannot read 7z")
                if not n:break
                f.write(buf.raw[:n])
        need(a.archive_read_next_header(x,C.byref(entry))==1,"more than one archive member")
    finally:
        a.archive_read_free(x)
        transport.unlink()

def run(folder, stage_headers=None):
    sets={}
    for k in ISOS:
        candidates=sorted(folder.glob(f"*CD_{k}*"))
        direct=[p for p in candidates if p.name.endswith(".iso")]
        if direct:
            need(len(direct)==1,"ambiguous direct ISO")
            original=load(direct[0],k)
        else:
            split=[p for p in candidates if re.search(r"\.7z\.\d{3}$",p.name)]
            need(len(split)>1 and [int(p.suffix[1:]) for p in split]==list(range(1,len(split)+1)),"missing split parts")
            with tempfile.TemporaryDirectory(prefix="genesis-metadata-") as d:
                path=Path(d)/"ORIGINAL.iso"
                multisplit(split,path)
                original=load(path,k)
        if stage_headers is not None:
            (stage_headers/(k+".MP0.header")).write_bytes(original[2]["MP0"][1])
            (stage_headers/(k+".ABC")).write_bytes(original[3])
        sets[k]=parse_evidence(k, original)
    bad={k:{"trials":0,"mismatch":0,"mismatch_by_check":{}} for k in ("TOC","ZONE","ABC","MP0")}
    # 56 directed original-to-original substitutions per resource. 'Mismatch' is
    # our host-coherence detector; this is NOT an OEM runtime check.
    for src,(t,z,rs,_) in sorted(sets.items()):
        for donor,(dt,dz,drs,_) in sorted(sets.items()):
            if donor==src:continue
            for typ,args in (("TOC",(dt,z,rs)),("ZONE",(t,dz,rs)),
                ("ABC",(t,z,rs|{"ABC":drs["ABC"]})),("MP0",(t,z,rs|{"MP0":drs["MP0"]}))):
                v=links(*args);c=bad[typ];c["trials"]+=1;c["mismatch"]+=not all(v.values())
                for tag,ok in v.items():
                    c["mismatch_by_check"][tag]=c["mismatch_by_check"].get(tag,0)+int(not ok)
    return {"scope":"host metadata differential; native region not observed",
            "originals":[v for _,_,_,v in sets.values()],"single_original_swaps":bad,
            "family_only_false_accept_all_single_original_swaps":sum(x["trials"] for x in bad.values()),
            "area_as_code_counterexamples":[k for k,(_,_,_,v) in sets.items() if not v["toc_area_is_db_code"]],
            "complete_authored_identity_ready":False,"release":"NO_GO"}

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("original_folder",type=Path)
    p.add_argument("--private-header-directory",type=Path,help="optional local header study inputs; never publish")
    a=p.parse_args()
    if a.private_header_directory is not None:a.private_header_directory.mkdir(exist_ok=False)
    print(json.dumps(run(a.original_folder,a.private_header_directory),sort_keys=True,indent=2))

