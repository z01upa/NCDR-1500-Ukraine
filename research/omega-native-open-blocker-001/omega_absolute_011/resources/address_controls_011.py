#!/usr/bin/env python3
"""Run exact private H26 lookup and refusal controls; report hashes, not rows."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from zipfile import ZipFile

from author_address_index_011 import (
    BASE, CAPSULE_RD, DB, GRAPH, RECEIPT, need, plain_pin, pretty, sha,
)

ARCHIVE = "65df1fde8df793f876fea93237149ffb9c90a0180ade5e02d8f701cdb3e9e039"
STALE = "2ef24148b1ea44c26621b74e2ff7585fb3e935c02773da1fceb07d24ceb4473f"
STALE_MEMBER = "H26-METRIC.NON_DRIVABLE/disabled/H26.MAP-FACTORY-002.NON_DRIVABLE.MP0.lab"
SCRIPT = Path(__file__).with_name("author_address_index_011.py")


def run(*args):
    return subprocess.run([sys.executable,"-B",str(SCRIPT),*map(str,args)], capture_output=True,
                          timeout=120, env={**os.environ,"PYTHONDONTWRITEBYTECODE":"1"})


def query(capsule,*args,graph=GRAPH):
    return run("lookup","--output",capsule,"--graph-sha256",graph,*args)


def guard(cp,phrase):
    need(cp.returncode==2 and not cp.stdout and phrase.encode("ascii") in cp.stderr,
         "negative did not stop at expected gate")
    return {"status":cp.returncode,"no_stdout":True,"guard":phrase}


def positive(a,b,*args):
    one,two=[query(src,*args) for src in (a,b)]
    need(one.returncode==two.returncode==0 and not one.stderr and not two.stderr and one.stdout==two.stdout,
         "actual paired lookup differs")
    return json.loads(one.stdout),sha(one.stdout)


def experiment(repo,h26,mf002,capsule,a,b,scratch):
    need(a.resolve()!=b.resolve(),"need distinct clean output directories")
    need(all((a/f).read_bytes()==(b/f).read_bytes() for f in (DB,RECEIPT)),
         "independent artifacts differ")
    controls={}
    for label,number,expect,n in (
        ("literal_non_latin_suffix","23А","unique_source_claim",1),
        ("literal_latin_homoglyph_does_not_match","23A","not_found",0),
        ("all_duplicate_exact_number_claimants_preserved","23","multiple_source_claims",4),
        ("distinct_hyphenated_suffix","23-А","unique_source_claim",1),
    ):
        out,h=positive(a,b,"--city","KHARKIV","--street","KOSMICHNA","--number",number)
        need(out["resolve"]==expect and len(out["claims"])==n, "unexpected observed exact house search")
        controls[label]={"lookup_receipt_sha256":h,"outcome":expect,"matched_claims":n}
    out,h=positive(a,b,"--city","PISOCHYN","--street","AHRARNYI PROVULOK","--number","1")
    need(out["resolve"]=="unique_source_claim" and len(out["claims"])==1 and out["city_ordinal"]==1,
         "expected real Pisochyn lookup")
    controls["second_city_typed_domain"]={"lookup_receipt_sha256":h,"matched_claims":1,"city_ordinal":1}
    with sqlite3.connect((a/DB).absolute().as_uri()+"?mode=ro&immutable=1",uri=True) as q:
        city,s1,s2,n = q.execute(
            """SELECT c.city,r1.held_rd_name,r2.held_rd_name,count(*)
               FROM s4_contact c JOIN road r1 ON c.rd_low=r1.rd JOIN road r2 ON c.rd_high=r2.rd
               GROUP BY c.city,c.rd_low,c.rd_high HAVING count(*)>1
               ORDER BY c.city,c.rd_low,c.rd_high LIMIT 1""").fetchone()
    q.close()
    u,h=positive(a,b,"--city",("KHARKIV","PISOCHYN")[city],"--street",s1,"--cross-street",s2)
    need(len(u["s4_structural_contacts"])==n and not u["native_iof_il_order_or_selection"],
         "nonunique S4 did not return every structural candidate")
    controls["all_structural_cross_street_heads_retained"]={"lookup_receipt_sha256":h,"candidate_heads":n}
    controls["wrong_actual_graph_revision_lookup"] = guard(
        query(a,"--city","KHARKIV","--street","KOSMICHNA","--number","23",graph=STALE),
        "query requests other physical MP0 revision")
    scratch.mkdir(parents=False,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".address-controls-",dir=scratch) as g:
        home=Path(g)
        mutated=home/"edited.NON_DRIVABLE.address"
        shutil.copytree(a,mutated)
        d=bytearray((mutated/DB).read_bytes()); d[68]^=1
        (mutated/DB).write_bytes(d)
        controls["edited_private_index_rejected"] = guard(
            query(mutated,"--city","KHARKIV"),"pinned input changed")
        original = capsule/"resource-chain.NON_DRIVABLE"
        if not original.exists():
            original = capsule
        wrong=home/"wrong-capsule"
        shutil.copytree(original,wrong)
        with mf002.open("rb") as f:
            need(hashlib.file_digest(f,"sha256").hexdigest()==ARCHIVE,"wrong original archive pin")
            f.seek(0)
            with ZipFile(f) as z:
                old=z.read(STALE_MEMBER)
        need(sha(old)==STALE,"stale same-body MP0 pin")
        chosen=wrong/"held/MP0.NON_DRIVABLE.lab"
        current=chosen.read_bytes()
        need(sha(current)==GRAPH and current[94:]==old[94:] and
             sha((wrong/"held/RD.NON_DRIVABLE.lab").read_bytes())==CAPSULE_RD,
             "negative must preserve genuine RD and actually use a same-body stale MP0")
        chosen.write_bytes(old)
        fresh=home/"must-not-exist.NON_DRIVABLE.address"
        cp=run("build","--repo",repo,"--h26",h26,"--capsule",wrong,"--output",fresh)
        outcome=guard(cp,"unexpected frozen member SHA-256")
        need(not fresh.exists(),"stale original created public output")
        controls["same_route_body_stale_edition_refusal"] = outcome|{"created_output":False}
    return {"schema":"omega011-author-address-real-controls-v1","base":BASE,
            "two_private_db_trees_identical":True,"graph_sha256":GRAPH,"controls":controls,
            "release":"NO_GO","provider_executed":False}


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("repo","h26","mf002","capsule","build-a","build-b","scratch"):
        p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args()
    try:
        out=experiment(a.repo,a.h26,a.mf002,a.capsule,a.build_a,a.build_b,a.scratch)
        print(pretty(out).decode("ascii"),end="")
    except (KeyError,OSError,ValueError,sqlite3.Error,subprocess.SubprocessError) as e:
        p.exit(2,"Address controls rejected: "+str(e)+"\n")
