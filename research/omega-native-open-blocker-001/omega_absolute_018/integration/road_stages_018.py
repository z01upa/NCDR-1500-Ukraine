"""Persistent split of ordinary geometry/S7 and checked singleton S8."""
from lab_build_018 import parse, require
from source_domains_018 import address_claims

MAP_FILES=("MP0.NON_DRIVABLE.mp0lab","MP0-BINDING-018.json")


def geometry(base16,source,layout):
    from author_road_017 import compile_layout
    from road_readback_017 import canonical
    require(type(source) is dict and "address_claims" not in source,"road input shadows surveyed addresses")
    graph=compile_layout(base16,{**source,"address_claims":[]},layout)
    files={k+".NON_DRIVABLE.page":v for k,v in graph["pages_in_order"].items()}
    files["binding.json"]=canonical(graph["binding"])
    return files


def reopen_pages(files):
    from road_readback_017 import bind, canonical, unique_json, token
    raw=files["binding.json"]
    expected=unique_json(raw)
    parts=set(expected["source"]["parcels"])
    require(all(token(p) for p in parts) and
            set(files)=={"binding.json"}|{p+".NON_DRIVABLE.page" for p in parts},
            "wrong authoritative parcel pages")
    checked=bind({p:files[p+".NON_DRIVABLE.page"] for p in sorted(parts)},
                 expected["source"],expected["layout"])
    require(checked["binding"]==expected and raw==canonical(expected),"held page evidence mismatch")
    return checked


def attach(base16, geom, addresses):
    # Same proven singleton representation as author_road_017.decorated.
    # Crucial delta: don't call the geometry/S7 builder on an address-only edit.
    from author_road_017 import helpers
    from road_readback_017 import bind, claims, ROW7
    require(not geom["addresses"],"geometry cache carried an unexpected S8")
    _,writer=helpers(base16)
    numeric=writer.helper(base16,"numeric")
    source={**geom["source_declarations"],"address_claims":address_claims(addresses)}
    surveyed=claims(source)
    pages={}
    old={(x["part"],x["ordinal"]):x for x in geom["owners"]}
    for part,blob in geom["pages_in_order"].items():
        records=[]
        for k,edge in geom["edge_names"][part].items():
            row=old[part,k]
            slots=[writer.SLOT_OFF,writer.SLOT_OFF]
            for side in (0,1):
                a=surveyed.get((edge,side))
                if a is not None and a["part"]==part:
                    q=a["number"]
                    slots[side]=(q%2,q,q)
            if any(s!=writer.SLOT_OFF for s in slots):
                records.extend(writer.authored_rows(ROW7.pack(k,0,row["rd"]),slots,numeric,split=True))
        pages[part]=writer.reframe(blob,b"".join(records))
    graph=bind(pages,source,geom["layout"])
    require(all(graph[k]==geom[k] for k in ("owners","heads","peers","legacy_projection","source_coverage","denied","veto")),
            "address extension changed geometry, physical ownership, or represented policy")
    return graph


def pack(base17, base16, geom, addresses, *, pages_only=False):
    road=attach(base16,reopen_pages(geom),addresses)
    if pages_only:
        from road_readback_017 import canonical
        return {"binding.json":canonical(road["binding"]),**{
            p+".NON_DRIVABLE.page":b for p,b in road["pages_in_order"].items()}}
    from mp0_container_018 import compile_bound_profile, canonical
    blob,binding,decoded=compile_bound_profile(base17,road)
    require(decoded["layout"]==road["layout"] and decoded["source_declarations"]==road["source_declarations"],
            "full MP0 readback changed semantic source or physical layout")
    return dict(zip(MAP_FILES,(blob,canonical(binding)),strict=True))


def open_road(base17,files):
    if "binding.json" in files:
        return reopen_pages(files)
    require(set(files)==set(MAP_FILES),"incomplete held MP0 output")
    from mp0_container_018 import read_profile
    return read_profile(files[MAP_FILES[0]],parse(files[MAP_FILES[1]]),base17=base17)
