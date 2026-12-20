"""Read-only evidence of ordinary mode->name->container dependencies.

Only reads an exact lawfully held original. Does not emit a CFG, assign a
region, analyze authentication or treat naming/format as live registration.
"""
from argparse import ArgumentParser
from hashlib import file_digest, sha256
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import struct
import zlib

from address_evidence_019 import need

TREE = Path("research/omega-native-open-blocker-001")
PROVIDER = TREE/"omega_absolute_017/provider"
PIN = {
    PROVIDER/"provider_sources_017.py":"6e8e077f41cb66bab576262031198b43c71558183791c915a6ab9ff113357c30",
    PROVIDER/"PROVIDER-SOURCE-PLAN-017.json":"547528c95e64c20dfa476c67885ebeb052ff5c127974854b9d1712dbf58a18e3",
    TREE/"genesis_001/NATIVE-ZONE-MODES.json":"b4f6abde6a4aefdbcd8c85241c492ede672191318e15b031e944d6c06d1985bf",
    TREE/"map_factory_004/NATIVE-ZONE-COHERENCE.json":"c7195fec4de8a6523d84670bc7890cceba22003fbf5db93c925e6a5433500ad5",
}
ROLES = ("ABC","CTY","CT","CL","RD","RT","RL","IL","IOF","PDX")
OFFSETS = (29,4,21,20,1,23,22,24,25,27)
TYPES = dict(ABC=28,CTY=3,CT=20,CL=19,RD=4,RT=22,RL=21,IL=20,IOF=21,PDX=26)
WINDOW = 77
SECTOR = 2048


def sha(raw):
    return sha256(raw).hexdigest()


def load(repo, rel):
    p = repo/rel
    raw = p.read_bytes()
    need(sha(raw) == PIN[rel], "historical evidence changed")
    if p.suffix == ".json":
        return json.loads(raw)
    spec = importlib.util.spec_from_file_location("omega019_pinned_original_provider",p)
    mod = importlib.util.module_from_spec(spec)
    exec(compile(raw,p.name,"exec"),vars(mod))
    return mod


def selectors(data):
    """Read ordinary selector positions in the documented finite window."""
    b=data[:WINDOW]
    head=re.match(rb"[a-zA-Z]{1,4}(?= )",b)
    need(head is not None,"ordinary textual region stem missing")
    j=b.find(b" ",head.end()+24)
    need(j>=0 and j+max(OFFSETS)<len(b),"ordinary selector window is truncated")
    ds={r:b[j+k]-48 for r,k in zip(ROLES,OFFSETS,strict=True)}
    need(set(ds.values()) <= {1,4},"unmeasured ordinary file mode")
    return head[0].decode("ascii").upper(),j,ds


def names(stem, ds):
    """Offline file choice only, never rewrites file paths or opening results."""
    need(type(stem) is str and re.fullmatch("[A-Z]{1,4}",stem) and
         set(ds)==set(ROLES) and all(type(v) is int and v in (1,4) for v in ds.values()),
         "unsupported ordinary selector set")
    return {k:stem+("Z" if ds[k]==1 else "")+"."+k for k in ROLES}


def detail(name, extent, get):
    """Identify the concrete container from the physical bytes, not the suffix."""
    pos,n,dirflag=extent
    need(not dirflag and 94<=n<=100_000_000,"not a bounded ordinary data member")
    start=pos*SECTOR
    raw=get(start,16)
    if raw[:4]!=b"zip\x01":
        return {"transport":"DIRECT","bytes":n,"type":struct.unpack_from("<H",get(start+84,2))[0]}
    stride,size,peak=struct.unpack_from("<III",raw,4)
    need(stride==3072 and stride<size<=120_000_000 and 0<peak<=stride,"invalid first ZIP1 lengths")
    blocks=(size+stride-1)//stride
    lo,hi=struct.unpack("<II",get(start+16,8))
    tail=struct.unpack("<I",get(start+16+4*blocks,4))[0]
    need(lo==16+4*(blocks+1) and 0<hi-lo<=stride and hi<=tail==n,
         "invalid physical ZIP1 span/table")
    page=get(start+lo,hi-lo)
    if len(page)!=stride:
        d=zlib.decompressobj()
        page=d.decompress(page,stride+1)
        need(d.eof and not d.unused_data and not d.unconsumed_tail,"invalid ZIP1 first page")
    need(len(page)==stride,"short logical header page")
    kind=struct.unpack_from("<H",page,84)[0]
    return {"transport":"ZIP1","bytes":n,"type":kind,"logical_extent":size,
            "physical_page_count":blocks}


def catalogue(stem, modes, stock, meta, inventory, get):
    """Assert exact original path/type correspondence; no live file outcomes."""
    expected=names(stem,modes)
    live_paths=stock["full_original_prefix"]
    short=stock["one_byte_short_prefix"]
    stale=stock["one_byte_short_with_prior_stock_state"]
    need(modes==live_paths["effective_modes"] and live_paths["store_count"]==10 and
         short["store_count"]==stale["store_count"]==0 and
         modes==stale["effective_modes"],"historical post-read state differs")
    cold=names(stem,short["effective_modes"])
    c_missing=sorted(r for r,name in cold.items() if name not in inventory)
    alternatives=sorted(r for r in ROLES if expected[r]!=cold[r])
    need(alternatives==c_missing==meta["paths_missing_using_original_defaults"] and len(alternatives)==3,
         "ordinary cold selector control disagrees with directory")
    output={}
    for k,name in expected.items():
        need(name in inventory,"ordinary projected file not present")
        z=detail(name,inventory[name],get)
        need(z["transport"]==("ZIP1" if modes[k]==1 else "DIRECT") and
             z["type"]==TYPES[k],"ordinary physical signature disagrees with selected role")
        output[k]=dict(mode=modes[k],**z)
    # MP0 / FEA suffixes must not be misclassified as ZIP1 by a directory join.
    outside={k:detail(stem+"Z."+k,inventory[stem+"Z."+k],get) for k in ("MP0","FEA")}
    need(all(a["transport"]=="DIRECT" for a in outside.values()),"original aggregate shape changed")
    return output,tuple(alternatives),outside


def description(toc, stem):
    """Separate a descriptive label from the ordinary file-selection anchor."""
    fields = {}
    for line in toc.splitlines():
        if b":" not in line:
            continue
        k,v=(x.strip() for x in line.split(b":",1))
        need(k not in fields,"duplicate display TOC field")
        fields[k]=v
    need({b"Area",b"db"} <= fields.keys(),"missing descriptive/DB keys")
    db=fields[b"db"].split(b"(",1)[0].strip().upper()
    need(db==stem.encode("ascii"),"TOC db key and ordinary selector stem differ")
    area=fields[b"Area"].strip().upper()
    return {"display_area_text_same_as_path_stem_on_this_disc":area==db,
            "db_lookup_stem_used":True,"display_area_used_as_lookup_stem":False}


def run(repo, iso):
    plan=load(repo,PROVIDER/"PROVIDER-SOURCE-PLAN-017.json")["media"]
    provider=load(repo,PROVIDER/"provider_sources_017.py")
    gen=load(repo,TREE/"genesis_001/NATIVE-ZONE-MODES.json")["source_ids"]["7184"]
    meta=load(repo,TREE/"map_factory_004/NATIVE-ZONE-COHERENCE.json")["witnesses"]["7184"]
    reader=provider.predecessor(repo,"omega_absolute_015/integration/source_handoff_015.py","o19_zone_original_ro")
    with os.fdopen(os.open(iso,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb",buffering=0) as stream:
        s=os.fstat(stream.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_size==plan["iso_bytes"] and
             file_digest(stream,"sha256").hexdigest()==plan["iso_sha256"],"wrong pinned original BeNeLux")
        inv,_=provider.tree_inventory(reader,stream)
        get=lambda pos,n: provider.at(reader,stream,pos,n)
        at, n, _=inv["ZONE.CFG"]
        data=get(at*SECTOR,n)
        need(n==78 and sha(data)==plan["resources"]["ZONE.CFG"]["sha256"]==
             meta["original_zone_sha256"],"original ZONE differs from predecessor proof")
        stem,pivot,ds=selectors(data)
        bits,missing,outside=catalogue(stem,ds,gen,meta,inv,get)
        tocs=[]
        for block in range(16,32):
            buf=get(block*SECTOR,SECTOR)
            if buf[0]==255:
                break
            enc="ascii" if buf[0]==1 else "utf-16-be" if buf[0]==2 and buf[88:91] in (b"%/@",b"%/C",b"%/E") else None
            if enc:
                tocs.append(reader.find(stream,reader.extent(buf[156:190]),
                                        "CDROM.TOC",False,enc,s.st_size))
        need(len(tocs)==2 and tocs[0]==tocs[1] and tocs[0][1]<=8192,"TOC namespaces differ")
        off,n,_=tocs[0]
        desc=description(get(off*SECTOR,n),stem)
        need(provider.same_stat(s,os.fstat(stream.fileno())),"original changed during inspection")
    return dict(schema="omega019-zone-ordinary-file-dependency-v1",status="BLOCKER 001 / NO_GO",
      scope="offline original, bounded real media prefix plus pinned post-read state only",
      original_iso_sha256=plan["iso_sha256"],original_zone_sha256=meta["original_zone_sha256"],
      file_selector_roles=bits,physical_matches=len(bits),descriptor=desc,
      media_namespaces_agree=True,selector_window=WINDOW,separator_relative_to_start=pivot,
      outside_NaviDB_mode_vector_file_controls=outside,
      short_post_read_cold_would_select_unavailable_names=list(missing),
      short_post_read_after_stock_state_can_appear_compatible=True,
      short_case_is_not_missing_file_evidence=True,
      live_file_absence_tested=False,author_zone_emitted=False,
      oem_live_optional_unproven=True,release_without_zone_demonstrated=False,
      ordinary_consumer_ABC_not_one_of_12_named_targets=True,
      physical_issued=False,iso_created=False,accepted_gates=[])


if __name__=="__main__":
    p=ArgumentParser(description=__doc__)
    p.add_argument("repo",type=Path)
    p.add_argument("original",type=Path)
    a=p.parse_args()
    try:
        print(json.dumps(run(a.repo,a.original),indent=2,sort_keys=True))
    except (ValueError,KeyError,TypeError,OSError,struct.error,zlib.error) as exc:
        p.exit(2,"original ZONE evidence held: "+str(exc)+"\n")
