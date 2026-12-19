"""Deterministic civil OSM graph + restriction IR. Never emits native map bytes."""
from __future__ import annotations
import argparse
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3 as sql
import stat
import tempfile
from xml.parsers import expat

BASE = "8d6a884638d8426c2827a63d80ef1a1646106bfc"
SCHEMA = "omega006-civil-road-ir-v1"
MODES = ("motorcar", "motor_vehicle", "vehicle", "access")
ONEWAY = ("oneway:motorcar", "oneway:motor_vehicle", "oneway:vehicle", "oneway")
ELIGIBLE = frozenset("motorway motorway_link trunk trunk_link primary primary_link secondary secondary_link tertiary tertiary_link unclassified residential living_street service road".split())
SIMPLE = frozenset("no_left_turn no_right_turn no_straight_on no_u_turn only_left_turn only_right_turn only_straight_on only_u_turn no_entry no_exit".split())
TAG_RE = re.compile(r"^[+-]?[0-9]{1,16}(?:\.[0-9]{1,7})?$")
SHA_RE = re.compile(r"^[0-9a-f]{64}$")
MAX_LIST = 32768
MAX_HITS = 64
MAX_SEARCH = 8192
TABLES = {
    "meta": "k",
    "n": "id",
    "w": "id",
    "seq": "w,i",
    "e": "w,i",
    "port": "n,w,i,side",
    "r": "id",
    "member": "r,i",
    "decision": "r",
}
DDL = """
PRAGMA journal_mode=DELETE;
PRAGMA temp_store=FILE;
PRAGMA cache_size=-16384;
CREATE TABLE meta(k TEXT PRIMARY KEY,v TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE n(id INTEGER PRIMARY KEY,ver INTEGER NOT NULL,x INTEGER NOT NULL,y INTEGER NOT NULL,control INTEGER NOT NULL);
CREATE TABLE w(id INTEGER PRIMARY KEY,ver INTEGER NOT NULL,class TEXT NOT NULL,shape_class TEXT NOT NULL,
               direction TEXT NOT NULL,access TEXT NOT NULL,qualifiers TEXT NOT NULL);
CREATE TABLE seq(w INTEGER NOT NULL,i INTEGER NOT NULL,n INTEGER NOT NULL,PRIMARY KEY(w,i)) WITHOUT ROWID;
CREATE TABLE e(w INTEGER NOT NULL,i INTEGER NOT NULL,a INTEGER NOT NULL,b INTEGER NOT NULL,
               geometry TEXT NOT NULL,PRIMARY KEY(w,i)) WITHOUT ROWID;
CREATE TABLE port(n INTEGER NOT NULL,w INTEGER NOT NULL,i INTEGER NOT NULL,side INTEGER NOT NULL,
                  PRIMARY KEY(n,w,i,side)) WITHOUT ROWID;
CREATE INDEX port_way ON port(w,n,i,side);
CREATE INDEX seq_node ON seq(w,n,i);
CREATE TABLE r(id INTEGER PRIMARY KEY,ver INTEGER NOT NULL,kind TEXT NOT NULL,tags TEXT NOT NULL);
CREATE TABLE member(r INTEGER NOT NULL,i INTEGER NOT NULL,kind TEXT NOT NULL,ref INTEGER NOT NULL,
                    role TEXT NOT NULL,PRIMARY KEY(r,i)) WITHOUT ROWID;
CREATE TABLE decision(r INTEGER PRIMARY KEY,scope TEXT NOT NULL,val TEXT NOT NULL,state TEXT NOT NULL,
                      compatible INTEGER NOT NULL,steps TEXT NOT NULL);
"""


def need(ok, why):
    if not ok:
        raise ValueError(why)


def canon(obj):
    return json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def ident(text, *, version=False):
    # Positive IDs, released snapshots only; an absent version is distinct from any known version.
    if version and text is None:
        return 0
    need(type(text) is str and re.fullmatch(r"[1-9][0-9]{0,18}", text) is not None,
         "expected positive, finite released OSM identifiers")
    val = int(text)
    need(val < 2**63, "OSM identifier exceeds the SQL signed-integer domain")
    return val


def coordinate(value, limit):
    need(type(value) is str and TAG_RE.fullmatch(value), "expected fixed-point OSM degrees (maximum 7 decimals)")
    sign = -1 if value[0] == "-" else 1
    whole, _, frac = value.lstrip("-+").partition(".")
    result = sign * (int(whole)*10_000_000 + int((frac+"0000000")[:7]))
    need(abs(result) <= limit*10_000_000, "geographic coordinate out of bounds")
    return result


def wire(e7):
    """Integer ties-to-even at 1e-5 degree, identical to Decimal-based MF002 input check."""
    q, r = divmod(e7, 100)
    return q + (r > 50 or (r == 50 and q % 2 == 1))


def transport(tags):
    explicit = next((tags[k] for k in ONEWAY if k in tags), None)
    access = next((tags[k] for k in MODES if k in tags), None)
    qualifier = sorted(k for k in tags if
        k.startswith(("access:", "vehicle:", "motor_vehicle:", "motorcar:")) or
        (k.startswith(("maxweight", "maxheight", "maxwidth", "maxlength", "maxspeed"))
            and k not in ("maxspeed",)) or
        (k.startswith("oneway:") and (k in ONEWAY or any(p in k.split(":")
             for p in ("conditional", "access", "vehicle", "motor_vehicle", "motorcar")))))
    direction = {"yes":"+","1":"+","true":"+","-1":"-","no":"B","0":"B","false":"B"}.get(explicit, "?")
    if any(k.startswith("oneway:") and k not in ONEWAY for k in qualifier):
        direction = "?"
    # None of these values form a legal or current access conclusion.
    access = {"yes":"explicit_yes","no":"explicit_no"}.get(
        access, "missing" if access is None else "qualified_value")
    highway = tags.get("highway", "")
    shape_class = ("area_not_admitted" if tags.get("area") == "yes" else
                   "linear_candidate" if highway in ELIGIBLE else "class_not_admitted")
    return highway, shape_class, direction, access, canon({
        k: tags[k] for k in sorted(set(qualifier) | {
            "junction", "bridge", "tunnel", "layer", "lanes", "lanes:forward",
            "lanes:backward", "surface", "maxspeed", "barrier"
        }) if k in tags
    }).decode("ascii")


def import_xml(db, handle, expected, max_bytes, size_hint=None):
    """Parse pinned local XML incrementally; no DTD, external entities, or network."""
    depth = 0
    current = None
    root_seen = root_closed = False
    p = expat.ParserCreate()
    p.buffer_text = True
    stream_digest = hashlib.sha256()
    count = 0

    def no_entity(*_):
        raise ValueError("DTD/entity/external content forbidden in an OSM snapshot")

    def start(name, attr):
        nonlocal depth, current, root_seen
        depth += 1
        need(len(attr) <= 96 and all(len(k) <= 1024 and len(v) <= 16384 for k,v in attr.items()),
             "OSM XML element attribute limits")
        if depth == 1:
            need(name == "osm" and attr.get("version") == "0.6" and not root_seen,
                 "only full OSM XML 0.6 snapshots are supported")
            root_seen = True
        elif depth == 2:
            if name in ("node","way","relation"):
                need(attr.get("visible","true") == "true" and "action" not in attr,
                     "history/diff/deleted rows require a separate snapshot normalizer")
                current = [name, attr, {}, [], []]
            else:
                need(name in ("bounds","note","meta","bound"), "unexpected OSM top-level record")
                current = None
        elif depth == 3:
            if current is None:
                return
            _,_,tags,refs,members = current
            if name == "tag":
                k,v = attr.get("k"),attr.get("v")
                need(k is not None and v is not None and k not in tags and len(tags)<512,
                     "OSM duplicate/missing/excess tags")
                tags[k] = v
            elif name == "nd" and current[0] == "way":
                need(len(refs)<MAX_LIST, "too many vertices in source way")
                refs.append(ident(attr.get("ref")))
            elif name == "member" and current[0] == "relation":
                need(len(members)<MAX_LIST and attr.get("type") in ("node","way","relation")
                     and "role" in attr, "invalid OSM member schema or count")
                members.append((attr["type"],ident(attr.get("ref")),attr["role"]))
            else:
                raise ValueError("unexpected child of OSM node, way, or relation")
        else:
            raise ValueError("OSM nesting exceeds the snapshot schema")

    def end(name):
        nonlocal current, depth, root_closed
        if depth == 2 and current is not None:
            kind,attrs,tags,refs,members = current
            i = ident(attrs.get("id"))
            v = ident(attrs.get("version"), version=True)
            if kind == "node":
                x,y = coordinate(attrs.get("lon"),180),coordinate(attrs.get("lat"),90)
                controlled = int(any(k in tags for k in MODES+("barrier",)) or
                                 tags.get("highway") in ("stop","traffic_signals","give_way","turning_circle",
                                                          "mini_roundabout","turning_loop") or
                                 tags.get("railway") in ("level_crossing","crossing"))
                db.execute("INSERT INTO n VALUES(?,?,?,?,?)", (i,v,x,y,controlled))
            elif kind == "way" and "highway" in tags:
                db.execute("INSERT INTO w VALUES(?,?,?,?,?,?,?)", (i,v,*transport(tags)))
                db.executemany("INSERT INTO seq VALUES(?,?,?)", ((i,k,n) for k,n in enumerate(refs)))
            elif kind == "relation":
                rk = tags.get("type","")
                if rk == "restriction" or rk.startswith("restriction:"):
                    keep = {k:v for k,v in tags.items() if k == "except" or
                            k == "restriction" or k.startswith("restriction:")}
                    db.execute("INSERT INTO r VALUES(?,?,?,?)", (i,v,rk,canon(keep).decode("ascii")))
                    db.executemany("INSERT INTO member VALUES(?,?,?,?,?)",
                         ((i,k,*m) for k,m in enumerate(members)))
            current = None
        if depth == 1:
            root_closed = True
        depth -= 1

    def characters(data):
        if depth < 2 or (depth==2 and current is not None):
            need(not data.strip(), "unexpected text inside OSM records")

    p.StartElementHandler = start
    p.EndElementHandler = end
    p.CharacterDataHandler = characters
    p.StartDoctypeDeclHandler = no_entity
    p.EntityDeclHandler = no_entity
    p.ExternalEntityRefHandler = no_entity
    try:
        while block := handle.read(1 << 20):
            count += len(block)
            need(count <= max_bytes, "OSM snapshot exceeds configured limit")
            stream_digest.update(block)
            p.Parse(block, False)
        p.Parse(b"", True)
    except expat.ExpatError as err:
        raise ValueError("malformed/truncated OSM XML") from err
    need(root_seen and root_closed and depth == 0 and (size_hint is None or count==size_hint),
         "incomplete or changed snapshot")
    need(stream_digest.hexdigest() == expected, "OSM input SHA-256 mismatch")
    return count


def graph(db, bbox):
    db.create_function("wire", 1, wire, deterministic=True)
    db.execute(
        """INSERT INTO e
        SELECT s.w,s.i,s.n,t.n,
               CASE WHEN a.id IS NULL OR b.id IS NULL THEN 'missing_endpoints'
                    WHEN s.n=t.n THEN 'same_source_node'
                    WHEN a.x=b.x AND a.y=b.y THEN 'coincident_distinct_nodes'
                    WHEN wire(a.x)=wire(b.x) AND wire(a.y)=wire(b.y) THEN 'collapsed_on_1e5_grid'
                    WHEN w.shape_class != 'linear_candidate' THEN w.shape_class
                    WHEN ? IS NOT NULL AND NOT (a.x BETWEEN ? AND ? AND a.y BETWEEN ? AND ?
                                            AND b.x BETWEEN ? AND ? AND b.y BETWEEN ? AND ?)
                        THEN 'outside_two_endpoint_window'
                    ELSE 'two_typed_endpoints'
                END
        FROM seq s JOIN seq t ON t.w=s.w AND t.i=s.i+1 JOIN w ON w.id=s.w
        LEFT JOIN n a ON a.id=s.n LEFT JOIN n b ON b.id=t.n
        ORDER BY s.w,s.i""",
        (None,)*(9) if bbox is None else
        (bbox[0],bbox[0],bbox[2],bbox[1],bbox[3],bbox[0],bbox[2],bbox[1],bbox[3]),
    )
    db.execute("INSERT INTO port SELECT a,w,i,0 FROM e WHERE geometry='two_typed_endpoints'")
    db.execute("INSERT INTO port SELECT b,w,i,1 FROM e WHERE geometry='two_typed_endpoints'")


def relation_semantics(kind,tags):
    text = tags.get("restriction:motorcar", tags.get("restriction",""))
    if "except" in tags or any(k.endswith(":conditional") for k in tags):
        return "conditional_or_exception_held", text
    if kind not in ("restriction","restriction:motorcar") or any(k not in
                    ("restriction","restriction:motorcar") for k in tags):
        return "mode_specific_unresolved", text
    if len(tags)>1 or (kind.endswith(":motorcar") and "restriction:motorcar" in tags):
        return "mixed_scope_unresolved", text
    scope = ("explicit_motorcar_source_tag" if text in SIMPLE and (
             kind.endswith(":motorcar") or "restriction:motorcar" in tags)
             else "generic_source_tag" if text in SIMPLE else "tag_not_interpreted")
    return scope,text


def admits(mode, sign):
    return mode not in ("+","-") or (mode=="+" and sign==1) or (mode=="-" and sign==-1)


class BoundExceeded(Exception):
    """A source relation is deliberately held; path count is unknown."""


def relation_geometry(db, members, val):
    """Return a bounded structural from/via/to witness. No turn is enforced.

    A step is [way ID, OSM occurrence index, sign in OSM order, start node, end node].
    Two or more possible paths never produce a chosen path. Geometry alone never
    resolves a same-way arm; an explicit direction may disprove an orientation.
    """
    groups = {r:[(t,w) for t,w,k in members if k==r] for r in ("from","via","to")}
    fm,via,tm = groups["from"],groups["via"],groups["to"]
    if (len(members)!=len(fm)+len(via)+len(tm) or len(fm)!=1 or len(tm)!=1 or not via
        or fm[0][0]!="way" or tm[0][0]!="way" or
        not ((len(via)==1 and via[0][0]=="node") or all(t=="way" for t,w in via))):
        return "unsupported_relation_roles",0,[]
    from_w, to_w = fm[0][1],tm[0][1]
    via_w=[x[1] for x in via] if via[0][0]=="way" else []
    if len(via_w)>8 or len(set(via_w))!=len(via_w):
        return "via_way_order_or_repetition_held",0,[]
    used=set([from_w,to_w,*via_w])
    modes={}
    for w in used:
        row=db.execute("SELECT shape_class,direction,access FROM w WHERE id=?",(w,)).fetchone()
        if row is None:
            return "member_way_not_in_snapshot",0,[]
        if row[0]!="linear_candidate":
            return "member_way_not_admitted",0,[]
        modes[w]=(row[1],row[2])
    mode_ok = lambda p: all(admits(modes[s[0]][0], s[2]) and modes[s[0]][1]!="explicit_no" for s in p)

    def arms(w,n,incoming):
        rs = db.execute("""SELECT p.i,p.side,e.a,e.b FROM port p JOIN e
                            ON e.w=p.w AND e.i=p.i WHERE p.w=? AND p.n=?
                            ORDER BY p.i,p.side LIMIT ?""",(w,n,MAX_HITS+1)).fetchall()
        if len(rs)>MAX_HITS:
            raise BoundExceeded
        for i,side,a,b in rs:
            sign = 1 if side==int(incoming) else -1
            yield [w,i,sign, a if sign==1 else b, b if sign==1 else a]

    def touch(w1,w2):
        vals = db.execute("""SELECT DISTINCT p.n FROM port p WHERE p.w=? AND
                             EXISTS (SELECT 1 FROM port q WHERE q.w=? AND q.n=p.n)
                             ORDER BY p.n LIMIT ?""", (w1,w2,MAX_HITS+1)).fetchall()
        if len(vals)>MAX_HITS:
            raise BoundExceeded
        return [r[0] for r in vals]

    def simple_piece(w,start,end):
        if start==end:
            return None
        if w not in idx:
            refs=[i for (i,) in db.execute("SELECT n FROM seq WHERE w=? ORDER BY i",(w,))]
            if len(refs)>MAX_SEARCH or len(refs)!=len(set(refs)):
                raise BoundExceeded
            rows=db.execute("SELECT i FROM port WHERE w=? AND side=0",(w,)).fetchall()
            idx[w]=(refs,{n:k for k,n in enumerate(refs)},{i for i, in rows})
        refs,where,admitted=idx[w]
        if start not in where or end not in where:
            return None
        x,y=where[start],where[end]
        low,high=sorted((x,y))
        if any(i not in admitted for i in range(low,high)):
            return None
        if x<y:
            return [[w,i,1,refs[i],refs[i+1]] for i in range(x,y)]
        return [[w,i,-1,refs[i+1],refs[i]] for i in range(x-1,y-1,-1)]

    paths, candidate = 0, None
    checked = possible = 0
    idx={}
    try:
        if not via_w:
            states=[(via[0][1],[],via[0][1])]
        else:
            ws=[from_w,*via_w,to_w]
            anchors=[touch(a,b) for a,b in zip(ws,ws[1:])]
            states=[(a,[],a) for a in anchors[0]]
            for k,w in enumerate(via_w):
                forward=[]
                for start,prefix,last in states:
                    for end in anchors[k+1]:
                        checked+=1
                        if checked>MAX_SEARCH:
                            raise BoundExceeded
                        piece=simple_piece(w,last,end)
                        if piece is not None:
                            if len(prefix)+len(piece)>MAX_SEARCH:
                                raise BoundExceeded
                            forward.append((start,prefix+piece,end))
                states=forward
        for entry,middle,exit in states:
            left=list(arms(from_w,entry,True))
            right=list(arms(to_w,exit,False))
            for a in left:
                for b in right:
                    checked+=1
                    if checked>MAX_SEARCH:
                        raise BoundExceeded
                    # Same way+orientation reversal identifies an unambiguous structural
                    # U-turn *only for a single via node*. No geometric angle tolerance.
                    reversal=a[:2]==b[:2] and a[2]==-b[2]
                    if not via_w and val in ("no_u_turn","only_u_turn") and from_w==to_w and not reversal:
                        continue
                    if not via_w and val in ("no_left_turn","no_right_turn","no_straight_on",
                                             "only_left_turn","only_right_turn","only_straight_on") and reversal:
                        continue
                    path=[a,*middle,b]
                    paths+=1
                    if mode_ok(path):
                        possible+=1
                        candidate=path
        if not paths:
            return "no_contiguous_source_path",0,[]
        if not possible:
            return "explicit_source_direction_or_access_conflict",0,[]
        if possible>1:
            return "ambiguous_source_occurrences",2,[]
        return ("unique_by_explicit_rejection" if paths>1 else "unique_source_occurrence_path"),1,candidate
    except BoundExceeded:
        return "bounded_search_or_repeated_via_held",0,[]


def decisions(db):
    for r,kind,s in db.execute("SELECT id,kind,tags FROM r ORDER BY id"):
        scope,val=relation_semantics(kind,json.loads(s))
        members=db.execute("SELECT kind,ref,role FROM member WHERE r=? ORDER BY i",(r,)).fetchall()
        state,n,path=relation_geometry(db,members,val)
        db.execute("INSERT INTO decision VALUES(?,?,?,?,?,?)",
                   (r,scope,val,state,n,canon(path).decode("ascii")))


def fingerprints(db):
    root=hashlib.sha256()
    out={}
    for name,order in TABLES.items():
        digest=hashlib.sha256()
        n=0
        for row in db.execute(f"SELECT * FROM {name} ORDER BY {order}"):
            digest.update(canon(row)+b"\n")
            n+=1
        out[name]={"rows":n,"logical_sha256":digest.hexdigest()}
        root.update(canon((name,n,digest.hexdigest()))+b"\n")
    return root.hexdigest(),out


def receipt(db):
    db_digest,tables=fingerprints(db)
    meta=dict(db.execute("SELECT k,v FROM meta"))
    grouped=lambda q: {k:n for k,n in db.execute(q)}
    return {
        "schema":SCHEMA,"base_commit":BASE,"release":"NO_GO","offline_only":True,
        "source":json.loads(meta["source"]),"logical_sha256":db_digest,"tables":tables,
        "geometry_counts":grouped("SELECT geometry,count(*) FROM e GROUP BY 1"),
        "eligible_source_direction_counts":grouped(
            "SELECT direction,count(*) FROM e JOIN w ON w.id=e.w WHERE geometry='two_typed_endpoints' GROUP BY 1"),
        "source_relation_states":grouped("SELECT state,count(*) FROM decision GROUP BY 1"),
        "source_relation_scopes":grouped("SELECT scope,count(*) FROM decision GROUP BY 1"),
        "source_relation_bound_paths":db.execute("SELECT count(*) FROM decision WHERE compatible=1").fetchone()[0],
        "cut_not_clipped":True,"legal_or_current_access_proven":False,"company_native_vehicle_encoding_proven":False,
        "native_route_or_iso_created":False,
    }


def connect_input(path):
    # rb is acquired once; bytes checked before any output is installed.
    need(not path.is_symlink(), "source cannot be a symlink")
    f=os.fdopen(os.open(path,os.O_RDONLY | getattr(os,"O_NOFOLLOW",0) |
                        getattr(os,"O_NONBLOCK",0)),"rb")
    if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
        f.close()
        raise ValueError("not a regular local source XML")
    return f


def query_db(path):
    need(path.is_file() and not path.is_symlink(),"expected regular graph database")
    db=sql.connect(path.resolve().as_uri()+"?mode=ro",uri=True)
    db.execute("PRAGMA query_only=ON")
    db.execute("PRAGMA trusted_schema=OFF")
    return db


def compile_graph(source, output, sha256, bbox=None, max_bytes=2_000_000_000):
    need(type(sha256) is str and SHA_RE.fullmatch(sha256),"expected pinned XML sha256")
    need(type(max_bytes) is int and 0<max_bytes<=128_000_000_000, "invalid XML byte limit")
    need(output.name.endswith(".NON_DRIVABLE") and output.parent.is_dir() and
         not output.parent.is_symlink() and not output.exists() and not output.is_symlink(),
         "expected new .NON_DRIVABLE directory; never replace a prior artifact")
    if bbox is not None:
        need(len(bbox)==4 and all(type(v) is int for v in bbox) and
             -1_800_000_000<=bbox[0]<bbox[2]<=1_800_000_000 and
             -900_000_000<=bbox[1]<bbox[3]<=900_000_000, "invalid window in integer 1e-7 degrees")
    tmp=Path(tempfile.mkdtemp(prefix=".road-ir-staging-",dir=output.parent))
    try:
        with connect_input(source) as f, closing(sql.connect(tmp/"ROAD-IR.NON_DRIVABLE.sqlite")) as db:
            st=os.fstat(f.fileno())
            need(st.st_size<=max_bytes, "source extent exceeds configured limit")
            db.executescript(DDL)
            with db:
                n=import_xml(db,f,sha256,max_bytes,st.st_size)
                graph(db,bbox)
                decisions(db)
                meta={"schema":SCHEMA,"source":canon(
                      {"osm_sha256":sha256,"bytes":n,"window_e7":bbox}).decode("ascii")}
                db.executemany("INSERT INTO meta VALUES(?,?)",sorted(meta.items()))
            result=receipt(db)
            need(db.execute("PRAGMA quick_check").fetchall()==[("ok",)], "database integrity")
        path=tmp/"ROAD-IR.NON_DRIVABLE.sqlite"
        path.chmod(0o600)
        with path.open("rb") as f:
            result["local_db_sha256"]=hashlib.file_digest(f,"sha256").hexdigest()
        result["sqlite_version"]=sql.sqlite_version
        (tmp/"ROAD-IR-RECEIPT.json").write_bytes(canon(result)+b"\n")
        # Install only after all checks. Fresh output runs are required; a
        # nonempty existing output cannot be renamed over on POSIX.
        need(not output.exists() and not output.is_symlink(), "output appeared during compilation")
        tmp.rename(output)
        return result
    except Exception:
        shutil.rmtree(tmp)
        raise


if __name__ == "__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("source",type=Path); p.add_argument("output",type=Path)
    p.add_argument("--sha256",required=True)
    p.add_argument("--bbox",nargs=4,type=int,metavar=("W_E7","S_E7","E_E7","N_E7"))
    p.add_argument("--max-bytes",type=int,default=2_000_000_000)
    print(json.dumps(compile_graph(**vars(p.parse_args())),indent=2,sort_keys=True))
