"""Reconstruct only the NUL-terminated publication text; never emit an ABC header."""
import argparse
from hashlib import file_digest
import json
from pathlib import Path
import re

from audit_original_headers import ISOS, directory, entry, need, read, resource


def format_text(code, publication_version):
    """A representation rule, not authority to assign an edition or compatibility version."""
    if not isinstance(code,bytes) or not re.fullmatch(rb"[A-Z][A-Z0-9]*",code):
        raise ValueError("expected a reviewed uppercase database code")
    if not isinstance(publication_version,bytes) or not re.fullmatch(
        rb"[0-9]{3}\.[0-9]{2}\.[0-9]{3}\.[0-9]{2}",publication_version
    ):
        raise ValueError("not the reviewed publication-version grammar")
    major, release, build, revision = publication_version.split(b".")
    value = code+major+release+build+b"."+revision+b"\0"
    if len(value)>16:
        raise ValueError("terminated text cannot fit at +48 in the +48..+63 span")
    return value


def toc_fields(raw):
    fields={}
    for line in raw.splitlines():
        key, sep, value=line.partition(b":")
        if sep and key in {b"db",b"Area",b"Version"}:
            need(key not in fields, "duplicate TOC field")
            fields[key]=value.strip()
    need(fields.keys()=={b"db",b"Area",b"Version"}, "missing TOC field")
    code, opening, detail=fields[b"db"].partition(b"(")
    need(opening and re.fullmatch(rb"[0-9]{4}Q[1-4]\)",detail) is not None,
         "unrecognized TOC database ID")
    return code.upper(), fields[b"Area"], fields[b"Version"]


def audit(identifier, path):
    with path.open("rb") as f:
        need(file_digest(f,"sha256").hexdigest()==ISOS[identifier],"wrong ISO")
        root=directory(f,entry(read(f,32768,2048)[156:]))
        code, area, version=toc_fields(read(f,*root["CDROM.TOC"]))
        expected=format_text(code,version)
        db=directory(f,root["DB"])
        mode_code=read(f,*db["ZONE.CFG"]).split()[0].upper()
        head={name.rsplit(".",1)[-1]:resource(f,ext)[0]
              for name,ext in db.items() if not name.endswith(".CFG")}
        need(len(head)==22 and all(len(x)>=84 for x in head.values()), "not the binary DB inventory")
        abc=head["ABC"]
        suffixes={k:x[48+len(expected):63] for k,x in head.items()}
    return {
        "matches_terminated_publication_text":sorted(k for k,x in head.items()
                                                if x[48:48+len(expected)]==expected),
        "area_is_not_database_code":area.upper()!=code,
        "zone_stem_matches_toc_database_code":mode_code==code,
        "nonzero_post_nul_before_63":sorted(k for k,x in suffixes.items() if any(x)),
        "byte_63_one":sorted(k for k,x in head.items() if x[63]==1),
        "byte_63_neither_zero_nor_one":sorted(k for k,x in head.items() if x[63] not in (0,1)),
        "zero_80_84":sum(x[80:84]==bytes(4) for x in head.values()),
        "abc_0_48_exactly_shared":sorted(k for k,x in head.items()
                                          if k!="ABC" and x[:48]==abc[:48]),
    }


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("original",nargs="+",metavar="ID=ISO")
    a=p.parse_args()
    slots=dict(v.split("=",1) for v in a.original)
    if len(slots)!=len(a.original) or not slots.keys()<=ISOS.keys():
        p.error("supply distinct known edition IDs")
    print(json.dumps({k:audit(k,Path(v)) for k,v in sorted(slots.items())},indent=2))
