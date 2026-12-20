"""Actual typed Road017 ordinary-format resource compilers, split by data use.

The functions consume independently reconstructed MP0 ownership. Scope is a
bounded fictional profile. Unproven fields and unsupported zones stay held.
"""
from lab_build_018 import encode, parse, require, sha
from source_domains_018 import admin_record, join_intent

INTENT="ATTESTATIONS.json"
CTY_WIRE="CTY.NON_DRIVABLE.zip1"
SEARCH_FILES={k:k+".NON_DRIVABLE.zip1" for k in ("CT","CL","RT","RL")}
PACK_RECEIPT="RESOURCES-018.json"


def one_pack(lib,rd,logical):
    pkg=lib[3]
    result={rd.FILES[k]:(pkg.pack_zip1(v) if rd.FILES[k].endswith(".zip1") else v)
            for k,v in logical.items()}
    for k,expected in logical.items():
        v=result[rd.FILES[k]]
        require((rd.zip_read(v)[0] if rd.FILES[k].endswith(".zip1") else v)==expected,
                "resource transport differs from compiler bytes")
    return result


def names(base16, road, admin):
    import author_pack_017 as old
    import pack_read_017 as rd
    lib=old.helpers(base16)
    graph=rd.named_graph(road)
    cities=admin_record(admin)["cities"]
    ordinary=old.compile_names(road,graph,rd.common_prefix(road),cities)
    files=one_pack(lib,rd,ordinary)
    # Keep CTY raw for the protected 017 reader and additionally read back
    # the genuine transport framing. This remains one cartographic role.
    wire=lib[3].pack_zip1(ordinary["CTY"])
    require(rd.zip_read(wire)[0]==ordinary["CTY"],"CTY ZIP1 physical binding")
    files[CTY_WIRE]=wire
    checked=names_read(road,files)
    require(checked["cities"]==tuple(cities),"independent CTY names changed")
    return files


def names_read(road, files):
    import pack_read_017 as rd
    keys=("CTY","RD","TYP")
    require(set(files)=={rd.FILES[k] for k in keys}|{CTY_WIRE},"wrong names artifact set")
    common=rd.common_prefix(road)
    graph=rd.named_graph(road)
    logic={k:(rd.zip_read(files[rd.FILES[k]])[0] if k=="TYP" else files[rd.FILES[k]]) for k in keys}
    require(rd.zip_read(files[CTY_WIRE])[0]==logic["CTY"],"raw and ZIP1 CTY disagree")
    counts={k:rd.unwrap(k,v,common) for k,v in logic.items()}
    cities,by_rd,boxes=rd.fixed_tables(logic,counts,graph)
    return {"logical":logic,"counts":counts,"street_names":by_rd,"cities":cities,"boxes":boxes,
            "edges":graph["edges"],"edition_sha256":road["edition_sha256"],"graph":graph}


def corners(base16,road,nm,admin):
    import author_pack_017 as old
    import pack_read_017 as rd
    lib=old.helpers(base16)
    common=rd.common_prefix(road)
    n=names_read(road,nm)
    v,expected=old.compile_corners(n["graph"],common,admin_record(admin)["corners"])
    counts={k:rd.unwrap(k,s,common) for k,s in v.items()}
    require(rd.corners(v,counts,n["graph"],n["street_names"],n["boxes"])==expected,
            "independent IL/IOF reader changed directed corner declaration")
    return one_pack(lib,rd,v)


def pdx(base16,road,nm,admin,poi):
    import author_pack_017 as old
    import pack_read_017 as rd
    lib=old.helpers(base16)
    n=names_read(road,nm)
    plan=join_intent(road,admin,poi)
    require(tuple(plan["cities"])==n["cities"],"PDX CTY namespace split")
    raw,expected,_=old.compile_pdx(n["graph"],plan,rd.common_prefix(road),lib)
    files=one_pack(lib,rd,{"PDX":raw})
    p,idx=rd.zip_read(files[rd.FILES["PDX"]])
    decoded=rd.pdx_body(p,idx,n["cities"],n["graph"],n["street_names"])
    require(tuple(decoded["categories"])==tuple(expected),"PDX category renumbered")
    for k,v in decoded["categories"].items():
        actual=v[:4]+tuple(tuple(r[:-1] for _,entries in deck for r in entries) for deck in v[4:])
        require(actual==expected[k],"PDX readback changed typed attachment")
    return {**files,INTENT:encode(plan)}


def search(road,nm):
    from author_search_018 import compile_search
    n=names_read(road,nm)
    result=compile_search(road,n["logical"]["RD"],n["logical"]["CTY"],n["logical"]["TYP"])
    require(set(result)==set(SEARCH_FILES),"incomplete qualified ordinary search files")
    read_search(road,n,result)
    return {SEARCH_FILES[k]:v for k,v in result.items()}


def read_search(road,n,result):
    from search_read_018 import read_search as parser
    return parser(road,n["logical"]["RD"],n["logical"]["CTY"],result,n["logical"]["TYP"])


def verify_resources(road,nm,cr,pd,search_files=None):
    import pack_read_017 as rd
    n=names_read(road,nm)
    actual={**nm,**cr,**pd}
    d=rd.decode(road,{k:actual[fn] for k,fn in rd.FILES.items()})
    plan=parse(pd[INTENT])
    require(plan["source_road_fixture_sha256"]==road["source_sha256"],"mixed resource/road source")
    rd.verify_intent(d,plan)
    out={"roles":{k:{"bytes":len(actual[v]),"sha256":sha(actual[v])}
                  for k,v in sorted(rd.FILES.items())},
         "CTY_logical_compatibility_sha256":sha(nm[rd.FILES["CTY"]]),
         "logical_sha256":{k:sha(v) for k,v in sorted(d["logical"].items())},
         "pdx_rows":d["pdx"]["rows"],"directed_corners":sum(map(len,d["corners"].values())),
         "typed_s5_edges":len(d["edges"]),"address_rows":len(d["s8"]),
         "physical_keys":sorted(d["edges"]),"city_names":d["cities"],
         "explicit_corner_policy_only":True,"native_provider":False,
         "physical_zone_written":False,"TYP_is_companion":True}
    out["roles"]["CTY"]={"bytes":len(nm[CTY_WIRE]),"sha256":sha(nm[CTY_WIRE])}
    if search_files is not None:
        require(set(search_files)==set(SEARCH_FILES.values()),"incomplete search file collection")
        searched=read_search(road,n,{k:search_files[v] for k,v in SEARCH_FILES.items()})
        out["roles"].update({k:{"bytes":len(search_files[v]),"sha256":sha(search_files[v])}
                              for k,v in SEARCH_FILES.items()})
        # Evidence is derived here from the actual readback. Its library
        # may return richer typed objects for callers; only bounded counts
        # and facts used by this package are persisted.
        require(isinstance(searched.receipt,dict) and searched.receipt,
                "search reader did not return typed evidence")
        out["search_opened"]=True
        out["search_readback"]=searched.receipt
    return out, d
