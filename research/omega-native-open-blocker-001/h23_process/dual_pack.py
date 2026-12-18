"""Immutable H6 + canonical H22 eight-resource physical staging; NO_GO.

Read exact inputs only. Never alter MP0, FEA, CTY, RD, or any logical header.
Wrap CT/CL/RT/RL with the existing H5 laboratory ZIP1 writer. Nothing here
realizes OEM compatibility, creates an ISO, or emits stock filenames.
"""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import shutil
import struct
import sys
import tempfile
import zipfile
import zlib

SIBLINGS = Path(__file__).resolve().parent.parent
sys.path.insert(0,str(SIBLINGS / "h5_factory"))
sys.path.insert(0,str(SIBLINGS / "h22_process"))
from h5_zip1 import wrap
from independent_search import run as verify_search

BASE="e1d1a0c6b41a3bfd317a263f51c23fbfa539de4e"
ARCHIVE_SHA="b1acf45d4e04e9dc44ccbd62a81aeec403db69972fe87614363fa3ab56c8555c"
SOURCE_SHA="a1287adb3e052d19b1bcc6b9175062ede088e88b298b107693cd08125edec741"
LEDGER_SHA="b5c33848cc1284677ed8aa92a865cf809724907443210173f219526c00eb822f"
ALT_SOURCE_SHA="98a4281cff8fd9785910b580792c10fb77d3a5eb4cf50a6b46815d2450bd61d3"
ALT_LEDGER_SHA="11ba24e2c0db8a70fd045b29b6a8399bb138a4dd838ce0208dd09ecb6aa802fc"
PRODUCER_RECEIPTS={False:"ef7472f0de999997bada42689f8368ea8ea720f4a7f4ff94c9d6572e2f71f858",
                   True:"717250e8b2785cdd14a5c39ead01bbbe49735a3df985757ca3c1391a862d5469"}
COUNTS={"CT":3,"CL":2,"RD":2976,"RT":0,"RL":2976}
UNCHANGED={
    "MP0":("KHARKIV-PISOCHYN-NON-DRIVABLE.mp0lab",
           "87c596e4690b1cbb1a922623670af3bc8cf8ad735078de79a137a233077990b0"),
    "FEA":("KHARKIV-PISOCHYN.NON_DRIVABLE.fealab",
           "941b99c321d788caa78709790bb93cd1deef668b7cf322aec6d77648d072940d"),
    "CTY":("CTY.NON_DRIVABLE.zip1lab",
           "9ca79b4ecf9405c38b3b022f9e4469b9bfc4aa1f69b4f9c920360cf4a22dd836"),
}
LOGICAL_PINS={
    "CT":"9e2cc79b964b608e3beb01e0a0a81c21a42c835e24a5df952d4512f6d60e3e01",
    "CL":"e72d4dde0e651eb85d0fe6b5f6408468c043a7a1a91ded3f4f461d94a6773622",
    "RD":"21605885be4415ad67fbcc126093f5b4febbf61fb90433858bff37283f991108",
    "RT":"c3741dbf8be867e484c1f8b7434a89332248816a54fcb503409f57cc36f45c3e",
    "RL":"8e4b99e86bafbb0685edcf6b1b6eefc270ee9cae8277873a93900dbf899b9bd7",
    "CTY":"4705928cf468a44073f344da8a5ac8ddecc243183f3d4a0c0f5becd1fa7a40b3",
}
NEW_ZIP=("CT","CL","RT","RL")
SEARCH_TYPES={"CT":20,"CL":19,"RD":4,"RT":22,"RL":21}
SUFFIX={"MP0":"mp0lab","FEA":"fealab","RD":"rdlogical",
        **{k:k.lower()+".zip1lab" for k in ("CTY",*NEW_ZIP)}}
MANIFEST="H23-MANIFEST.json"
PACKAGE="H23-DUAL-EIGHT.NON_DRIVABLE.zip"
ATTRIBUTION=("Contains map-derived data © OpenStreetMap contributors, ODbL 1.0 "
             "(https://www.openstreetmap.org/copyright).\n"
             "Laboratory artifact only. Not for media or driving.\n").encode("utf-8")

def sha(b): return hashlib.sha256(b).hexdigest()

def need(ok, why):
    if not ok:
        raise ValueError(why)

def require_digest(data,expected,label):
    need(sha(data)==expected, f"{label}: different source/profile revision")

def encode_json(obj):
    return (json.dumps(obj,sort_keys=True,indent=2,ensure_ascii=False)+"\n").encode("utf-8")

class DeflateReader:
    """Independent libdeflate physical readback; no H5 parser/metadata helpers."""
    def __enter__(self):
        self.lib=C.CDLL("libdeflate.so.0")
        self.lib.libdeflate_alloc_decompressor.restype=C.c_void_p
        self.lib.libdeflate_free_decompressor.argtypes=[C.c_void_p]
        self.f=self.lib.libdeflate_zlib_decompress_ex
        self.f.argtypes=[C.c_void_p,C.c_char_p,C.c_size_t,C.c_void_p,C.c_size_t,
                         C.POINTER(C.c_size_t),C.POINTER(C.c_size_t)]
        self.f.restype=C.c_int
        self.context=self.lib.libdeflate_alloc_decompressor()
        need(self.context, "independent libdeflate unavailable")
        return self
    def __exit__(self,*_): self.lib.libdeflate_free_decompressor(self.context)
    def inflate_exact(self, wire, total):
        data=C.create_string_buffer(total)
        used=C.c_size_t(); written=C.c_size_t()
        ret=self.f(self.context,wire,len(wire),data,total,C.byref(used),C.byref(written))
        need((ret,used.value,written.value)==(0,len(wire),total), "ZIP1 chunk input/output extent")
        return data.raw
    def wrap_read(self, data):
        need(len(data)>=24,"short ZIP1")
        magic,stride,total,declared=struct.unpack_from("<4sIII",data)
        need(magic==b"zip\x01" and stride==3072 and 94<=total<=4*1024*1024,"ZIP1 header")
        n=(total+stride-1)//stride
        need(16+4*(n+1)<=len(data),"ZIP1 offsets outside resource")
        offsets=struct.unpack_from(f"<{n+1}I",data,16)
        need(offsets[0]==16+4*(n+1) and offsets[-1]==len(data),"ZIP1 data extent")
        chunks=[]
        maximum=0
        for i,(a,b) in enumerate(zip(offsets,offsets[1:])):
            want=min(stride,total-i*stride)
            span=b-a
            need(1<=span<=len(data) and span!=want,"ZIP1 offset order or ambiguous stored branch")
            maximum=max(maximum,span)
            chunks.append(self.inflate_exact(data[a:b],want))
        need(maximum==declared,"ZIP1 +12 max-span disagrees")
        return b"".join(chunks),offsets,maximum

def load_sources(archive, logical_dir, alt=False):
    require_digest(archive.read_bytes(),ARCHIVE_SHA,"H6 dual archive")
    with zipfile.ZipFile(archive) as z:
        h6=json.loads(z.read("H6-MANIFEST.json"))
        need(h6.get("native_accepted") is False and h6.get("drivable") is False,
             "H6 native or road marker")
        base_files={}
        for k,(file,pin) in UNCHANGED.items():
            b=z.read(file)
            require_digest(b,pin,f"H6 {k}")
            need(h6["resources"][k]["output_sha256"]==pin,"H6 manifest member mismatch")
            base_files[k]=b
    receipt=(logical_dir/"DUAL-SEARCH-EVIDENCE.json").read_bytes()
    require_digest(receipt,PRODUCER_RECEIPTS[alt],"H22 canonical/explicit alternate producer receipt")
    producer=json.loads(receipt)
    pins=producer.get("pins",{})
    source,ledger,revision=(ALT_SOURCE_SHA,ALT_LEDGER_SHA,"reviewed_envelope_765_ways") if alt else (
                           SOURCE_SHA,LEDGER_SHA,"canonical_national_769_ways")
    need(pins.get("source_sha256")==source and pins.get("ledger_sha256")==ledger
         and pins.get("source_revision")==revision
         and pins.get("mp0_sha256")==UNCHANGED["MP0"][1] and pins.get("cty_sha256")==LOGICAL_PINS["CTY"]
         and producer.get("native_accepted") is False and producer.get("release")=="NO_GO"
         and producer.get("logical_sha256")=={k:LOGICAL_PINS[k] for k in SEARCH_TYPES},
         "H22 producer receipt does not match the explicitly selected pinned input")
    staged={}
    for k,i in SEARCH_TYPES.items():
        b=(logical_dir/f"DUAL.NON_DRIVABLE.{k.lower()}logical").read_bytes()
        require_digest(b, LOGICAL_PINS[k],f"H22 {k}")
        kind, count, size=struct.unpack_from("<HII",b,84)
        prefix=b"SIEMENS\0"+bytes(76) if k=="RD" else bytes(84)
        need((b[:84],kind,count,size)==(prefix,i,COUNTS[k],len(b)),
             f"H22 {k}: not the reviewed non-OEM logical header")
        staged[k]=b
    return base_files,staged,dict(h6_archive_sha256=ARCHIVE_SHA,h22_source_sha256=source,
                                   h22_ledger_sha256=ledger,h22_receipt_sha256=sha(receipt),
                                   h22_source_revision=revision)

def verify_cty(data):
    require_digest(data,LOGICAL_PINS["CTY"],"H6 CTY logical")
    need(data[:84]==b"SIEMENS\0"+bytes(76) and struct.unpack_from("<HII",data,84)==(3,2,450),
         "H6 CTY logical marker")
    result={}
    for i,label in enumerate((b"KHARKIV",b"PISOCHYN")):
        row=data[94+178*i:94+178*(i+1)]
        need(struct.unpack_from("<H",row,0)[0]==i and row[34:70].split(b"\0")[0]==label,
             "H6 CTY label or ordinal")
        result[label.decode()]=i
    return result

def pack_data(archive,logical_dir,alt=False):
    base, staged, source_receipt=load_sources(archive,logical_dir,alt)
    physical={**base,**{k:wrap(staged[k]) for k in NEW_ZIP},"RD":staged["RD"]}
    rows={}
    docs={}
    with DeflateReader() as read:
        for k,data in sorted(physical.items()):
            row=dict(name=f"DUAL.NON_DRIVABLE.{SUFFIX[k]}",
                     source="immutable H6 dual" if k in base else source_receipt["h22_source_revision"],
                     physical_sha256=sha(data),physical_bytes=len(data),
                     logical_sha256=None,logical_bytes=None)
            if k in NEW_ZIP or k=="CTY":
                decoded,offsets,maximum=read.wrap_read(data)
                require_digest(decoded,LOGICAL_PINS[k],f"physical unpack {k}")
                need(k=="CTY" or decoded==staged[k],f"{k}: logical bytes differ")
                docs[k]=decoded
                row.update(container="ZIP1 lab",logical_sha256=sha(decoded),logical_bytes=len(decoded),
                           zip1_blocks=len(offsets)-1,zip1_max_span=maximum)
            elif k=="RD":
                docs[k]=data
                row.update(container="raw lab",logical_sha256=sha(data),logical_bytes=len(data))
            else:
                row.update(container="immutable H6 offline graph" if k=="MP0" else "immutable H6 offline graphics")
            rows[k]=row
    owners=verify_cty(docs["CTY"])
    _,cl_rows,_=struct.unpack_from("<HII",docs["CL"],84)
    need(cl_rows==2,"CL city count")
    for i in range(2):
        city, label, _=struct.unpack_from("<I36sI",docs["CL"],94+44*i)
        need(owners[label.split(b"\0")[0].decode()]==city,"CL owner vs CTY ordinal mismatch")
    search=verify_search(docs)
    need(sum(d["rd_rows"] for d in search["domains"].values())==2976 and
         search["canonical_city_kosmichna"] and search["cross_city_equal_names"]==72,
         "authored search regression after physical readback")
    result=dict(profile="H23 DUAL EIGHT RESOURCE LAB ONLY",
                base_commit=BASE, release="NO_GO", drivable=False, native_accepted=False,
                iso_created=False, resources=rows,
                input_pins=source_receipt,
                mp0_plus64_unchanged=True,
                preserved_resources=["CTY","FEA","MP0","RD"],
                emitted_lab_zip1=list(NEW_ZIP), zlib_runtime=zlib.ZLIB_RUNTIME_VERSION,
                physical_readback_library="libdeflate",host_search=search)
    return physical,result

def emit(out,physical,result,archive):
    need(not out.exists(),"output already exists; use a new directory")
    if not out.parent.is_dir():
        raise ValueError("output parent missing")
    stage=Path(tempfile.mkdtemp(prefix=".h23-stage-",dir=out.parent))
    try:
        inventory={row["name"]:physical[k] for k,row in result["resources"].items()}
        inventory[MANIFEST]=encode_json(result)
        inventory["ATTRIBUTION.txt"]=ATTRIBUTION
        for name,data in sorted(inventory.items()):
            (stage/name).write_bytes(data)
        if archive:
            path=stage/PACKAGE
            with zipfile.ZipFile(path,"x") as z:
                for name,data in sorted(inventory.items()):
                    info=zipfile.ZipInfo(name,date_time=(2000,1,1,0,0,0))
                    info.create_system=3
                    info.external_attr=0o100644<<16
                    z.writestr(info,data,compress_type=zipfile.ZIP_STORED)
            with zipfile.ZipFile(path) as r:
                need(sorted(r.namelist())==sorted(inventory),"package inventory")
                need(all(r.read(n)==v for n,v in inventory.items()),"package readback")
        stage.rename(out)
    except Exception:
        shutil.rmtree(stage,ignore_errors=True)
        raise

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("h6_dual",type=Path)
    p.add_argument("h22_logical",type=Path)
    p.add_argument("out",type=Path)
    p.add_argument("--zip",action="store_true",help="also create deterministic non-drivable local ZIP; never ISO")
    p.add_argument("--reviewed-alt",action="store_true",
                   help="explicitly select H22's equivalent 765-way source revision")
    args=p.parse_args()
    physical,result=pack_data(args.h6_dual,args.h22_logical,args.reviewed_alt)
    emit(args.out,physical,result,args.zip)
    print(encode_json(result).decode(),end="")

if __name__=="__main__":
    main()
