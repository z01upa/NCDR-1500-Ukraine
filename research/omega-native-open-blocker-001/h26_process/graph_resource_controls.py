"""H26 independent negative controls on RAM copies, never writing a map member."""
import argparse
import importlib.util
import json
from pathlib import Path

from graph_resource_reissue import check_resource_set, identity_reader, load_h23, need, parse_graph, sha

H26 = "824ec2a50abba48c3657e8c894bba4d16c3dcb765140dad8b2298c7e0130b642"

def flip(blob,j):
    return blob[:j]+bytes([blob[j]^1])+blob[j+1:]

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("h23_archive","h26_dir","independent_s4s5_reader","independent_search_reader"):
        p.add_argument(name,type=Path)
    a=p.parse_args()
    m,old=load_h23(a.h23_archive)
    new={k:(a.h26_dir/v["name"]).read_bytes() for k,v in m["resources"].items()}
    fresh=new.pop("MP0")
    need(sha(fresh)==H26,"not the independently reproduced H26 candidate")
    read=identity_reader(a.independent_s4s5_reader)
    spec=importlib.util.spec_from_file_location("h22_independent_search",a.independent_search_reader)
    reader=importlib.util.module_from_spec(spec); spec.loader.exec_module(reader)
    check_resource_set(old,new,m,reader.run)
    negatives={}
    def reject(name, op):
        try:op()
        except ValueError as ex:negatives[name]=str(ex)
        else:raise ValueError("negative accepted: "+name)
    reject("changed_mp0_plus64",lambda:parse_graph(flip(fresh,64),read,new=True,version=old["MP0"][:86]))
    reject("truncated_mp0",lambda:parse_graph(fresh[:-1],read,new=True,version=old["MP0"][:86]))
    for k in sorted(new):
        v=flip(new[k],min(103,len(new[k])-1))
        reject("same_length_change_"+k,lambda:check_resource_set(old,dict(new,**{k:v}),m,reader.run))
    print(json.dumps(dict(release="NO_GO",new_graph_sha256=H26,negative_controls=negatives),
                     sort_keys=True,indent=2))

if __name__=="__main__":
    main()
