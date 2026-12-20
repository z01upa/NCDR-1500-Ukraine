"""OMEGA 023: disk-backed snapshot index. Private inputs and indexes, public aggregate receipts."""
import argparse
import hashlib
import json
import os
import re
import sqlite3
import tempfile
from decimal import Decimal
from pathlib import Path
from xml.parsers import expat

KINDS = {"n":"node","w":"way","r":"relation"}
SCHEMA = """
PRAGMA cache_size=-16384;
PRAGMA temp_store=FILE;
CREATE TABLE objects(kind TEXT NOT NULL,id INTEGER NOT NULL,version INTEGER,stamp TEXT,
 lon_e7 INTEGER,lat_e7 INTEGER,tags TEXT NOT NULL,metadata TEXT NOT NULL,PRIMARY KEY(kind,id)) WITHOUT ROWID;
CREATE TABLE refs(owner_kind TEXT NOT NULL,owner_id INTEGER NOT NULL,ordinal INTEGER NOT NULL,
 target_kind TEXT NOT NULL,target_id INTEGER NOT NULL,role TEXT NOT NULL,
 PRIMARY KEY(owner_kind,owner_id,ordinal)) WITHOUT ROWID;
CREATE TABLE manifest(key TEXT PRIMARY KEY,value TEXT NOT NULL) WITHOUT ROWID;
"""
def canon(obj):
    return json.dumps(obj,separators=(",",":"),sort_keys=True,ensure_ascii=False,allow_nan=False)

def e7(value,limit):
    d=Decimal(value)*10_000_000
    if not d.is_finite() or d!=d.to_integral_value() or abs(d)>limit*10_000_000:
        raise ValueError("invalid or sub-E7 coordinate: cannot silently quantize")
    return int(d)

def positive(i):
    i=int(i)
    if not 0<i<=2**63-1: raise ValueError("require positive signed-64-bit snapshot ID")
    return i

def add(cx,k,i,ver,stamp,x,y,tags,meta,refs):
    i=positive(i)
    if ver is not None and int(ver)<1: raise ValueError("nonpositive version")
    cx.execute("INSERT INTO objects VALUES(?,?,?,?,?,?,?,?)",
               (k,i,None if ver is None else int(ver),stamp,x,y,canon(tags) if tags else '{}',canon(meta) if meta else '{}'))
    if refs:
        cx.executemany("INSERT INTO refs VALUES(?,?,?,?,?,?)",((k,i,n,t,positive(v),r) for n,(t,v,r) in enumerate(refs)))

def xml_parser(cx):
    p=expat.ParserCreate()
    stack=[]; root_metadata={}; attrs={}; tags={}; refs=[]
    def fail(*unused): raise ValueError("unsupported XML structure/DTD in OSM snapshot")
    def start(k,a):
        nonlocal attrs,tags,refs
        if not stack:
            if k!="osm" or a.get("version")!="0.6": fail()
            root_metadata["osm"]=dict(a)
        elif len(stack)==1:
            if k in KINDS.values(): attrs=dict(a);tags={};refs=[]
            elif k in ("bounds","meta","note"):
                root_metadata.setdefault(k,[]).append(dict(a))
            else: fail()
        elif len(stack)==2 and stack[-1] in KINDS.values():
            if k=="tag":
                if a["k"] in tags: raise ValueError("duplicate object tag key")
                tags[a["k"]]=a["v"]
            elif stack[-1]=="way" and k=="nd": refs.append(("node",a["ref"],""))
            elif stack[-1]=="relation" and k=="member" and a["type"] in KINDS.values():
                refs.append((a["type"],a["ref"],a["role"]))
            else: fail()
        else: fail()
        stack.append(k)
    def end(k):
        if k in KINDS.values() and len(stack)==2:
            ver=attrs.pop("version",None); stamp=attrs.pop("timestamp",None); i=attrs.pop("id")
            x=y=None
            if k=="node":
                x=e7(attrs.pop("lon"),180); y=e7(attrs.pop("lat"),90)
            if attrs.get("visible","true") not in ("true","1"): raise ValueError("deleted object in snapshot")
            add(cx,k,i,ver,stamp,x,y,tags,attrs,refs)
        stack.pop()
    def chars(s):
        if stack and stack[-1]=="note":
            o=root_metadata["note"][-1];o["text"]=o.get("text","")+s
        elif s.strip(): fail()
    p.StartElementHandler=start;p.EndElementHandler=end;p.CharacterDataHandler=chars
    p.StartDoctypeDeclHandler=fail;p.ExternalEntityRefHandler=fail
    return p,root_metadata

def pbf_parse(cx,path):
    try: import osmium
    except ImportError as e: raise RuntimeError("PBF requires installed osmium==4.2.0") from e
    fp=osmium.FileProcessor(osmium.io.File(str(path),"pbf"))
    h=fp.header
    if h.has_multiple_object_versions: raise ValueError("require snapshot, not history")
    header={k:h.get(k) for k in ("generator","osmosis_replication_timestamp","osmosis_replication_sequence_number",
                                  "osmosis_replication_base_url") if h.get(k)}
    bounds=h.box()
    if bounds.valid(): header["bounds_e7"]=[bounds.bottom_left.x,bounds.bottom_left.y,bounds.top_right.x,bounds.top_right.y]
    for obj in fp:
        k=KINDS[obj.type_str()]
        if not obj.visible: raise ValueError("deleted object in snapshot")
        tags={}
        for t in obj.tags:
            if t.k in tags: raise ValueError("duplicate object tag key")
            tags[t.k]=t.v
        x=y=None;refs=()
        if k=="node":
            if not obj.location.valid(): raise ValueError("missing PBF node location")
            x,y=obj.location.x,obj.location.y
            if abs(x)>1_800_000_000 or abs(y)>900_000_000: raise ValueError("out of bounds")
        elif k=="way": refs=(("node",n.ref,"") for n in obj.nodes)
        else: refs=((KINDS[m.type],m.ref,m.role) for m in obj.members)
        meta={}
        if obj.uid: meta["uid"]=str(obj.uid)
        if obj.user: meta["user"]=obj.user
        if obj.changeset: meta["changeset"]=str(obj.changeset)
        ts=obj.timestamp.isoformat().replace("+00:00","Z")
        add(cx,k,obj.id,obj.version or None,None if ts=="1970-01-01T00:00:00Z" else ts,x,y,tags,meta,refs)
    return header

def digest_rows(cx,sql):
    h=hashlib.sha256()
    for row in cx.execute(sql):
        h.update(canon(row).encode());h.update(b'\n')
    return h.hexdigest()

def finish(cx,h,size,fmt,header):
    cx.execute("CREATE INDEX ref_target ON refs(target_kind,target_id)")
    cx.execute("""CREATE VIEW missing_references AS SELECT r.* FROM refs r LEFT JOIN objects o
     ON o.kind=r.target_kind AND o.id=r.target_id WHERE o.id IS NULL""")
    counts=dict(cx.execute("SELECT kind,count(*) FROM objects GROUP BY kind"))
    if not counts: raise ValueError("empty snapshot")
    components={}
    for name,sql in {
        "geometry":"SELECT kind,id,lon_e7,lat_e7 FROM objects ORDER BY kind,id",
        "membership":"SELECT * FROM refs ORDER BY owner_kind,owner_id,ordinal",
        "semantics":"SELECT kind,id,tags FROM objects ORDER BY kind,id",
        "metadata":"SELECT kind,id,version,stamp,metadata FROM objects ORDER BY kind,id",
    }.items():
        components[name+"_sha256"]=digest_rows(cx,sql)
    r=dict(schema="omega023-osm-index/v1",format=fmt,source_sha256=h,size_bytes=size,
        counts=counts,root_metadata=header,
        versioned_objects=cx.execute("SELECT count(*) FROM objects WHERE version IS NOT NULL").fetchone()[0],
        references=cx.execute("SELECT count(*) FROM refs").fetchone()[0],
        missing_refs=cx.execute("SELECT count(*) FROM missing_references").fetchone()[0],
        incomplete_restriction_relations=cx.execute("""SELECT count(DISTINCT r.owner_id)
        FROM missing_references r JOIN objects o ON o.kind='relation' AND r.owner_kind=o.kind AND o.id=r.owner_id
        WHERE json_extract(o.tags,'$.type') LIKE 'restriction%' OR EXISTS(SELECT 1 FROM json_each(o.tags)
        WHERE key='restriction' OR key LIKE 'restriction:%')""").fetchone()[0],
        **components,index_sha256=hashlib.sha256(canon(components).encode()).hexdigest(),
        disposition="PRIVATE_SOURCE_ONLY_NO_NATIVE_PERMISSIONS")
    cx.execute("INSERT INTO manifest VALUES('receipt',?)",(canon(r),))
    return r

def build_index(source,db,*,format,expected_sha256,chunk_size=1048576):
    """Import one snapshot. Never overwrite an existing index. Missing references are retained and reported."""
    source,db=Path(source),Path(db)
    if format not in ("xml","pbf") or not re.fullmatch("[a-f0-9]{64}",expected_sha256): raise ValueError("format or SHA-256")
    if not isinstance(chunk_size,int) or not 0<chunk_size<=16*1024**2: raise ValueError("chunk size")
    if os.path.lexists(db): raise FileExistsError(db)
    with tempfile.TemporaryDirectory(prefix=".omega023-",dir=db.parent) as stage:
        tmp=Path(stage)/"index.sqlite";pbf=Path(stage)/"private.osm.pbf"
        cx=sqlite3.connect(tmp)
        try:
            cx.executescript(SCHEMA);cx.execute("BEGIN")
            h=hashlib.sha256();size=0
            parser,header=xml_parser(cx) if format=="xml" else (None,{})
            from contextlib import nullcontext
            with source.open("rb") as f, (pbf.open("xb") if format=="pbf" else nullcontext()) as spool:
                while b:=f.read(chunk_size):
                    h.update(b);size+=len(b)
                    if parser is not None: parser.Parse(b,False)
                    else: spool.write(b)
            if h.hexdigest()!=expected_sha256: raise ValueError("source SHA-256 mismatch")
            if parser is not None: parser.Parse(b"",True)
            else: header=pbf_parse(cx,pbf)
            r=finish(cx,h.hexdigest(),size,format,header);cx.commit()
        finally: cx.close()
        os.link(tmp,db)
        return r

def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument("source",type=Path)
    ap.add_argument("db",type=Path);ap.add_argument("sha256");ap.add_argument("--format",required=True,choices=["xml","pbf"])
    a=ap.parse_args();print(json.dumps(build_index(a.source,a.db,format=a.format,expected_sha256=a.sha256),sort_keys=True,indent=2))
if __name__=="__main__":main()

