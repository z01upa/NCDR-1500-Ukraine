"""Detached typed S4/S5 references and revision-bound RD reissue; no S8/IOF/IL."""
from dataclasses import dataclass
from pathlib import Path
from struct import unpack_from
import argparse
import importlib.util
import json
import sys

root = Path(__file__).resolve().parent.parent
for stage in ("h22_process", "h21_process"):
    sys.path.insert(0,str(root/stage))
from occurrence_binding import canon, sha, require_binding
from graph_scope import catalogue, parcel, READER_PIN

S4, S5 = "S4_HEAD", "S5_EDGE"
SCHEMA = "h23-typed-rd-occurrence-v1"
NEW_GRAPH = "87c596e4690b1cbb1a922623670af3bc8cf8ad735078de79a137a233077990b0"
NEW_BINDING = "9f42c7eb3cacf92c8f5e2cf1fa6ea954ae2bd73dd2055124553287b0f10f8d9a"
NEW_RD_DATA = "05a4e8a19fc53ad7abd9feba045fa731966b3579e4957df3b424cdf4906179eb"

def need(flag, why):
    if not flag:
        raise ValueError(why)

def strict_json(blob):
    def pairs(xs):
        d = dict(xs)
        need(len(d) == len(xs), "duplicate JSON property")
        return d
    return json.loads(blob, object_pairs_hook=pairs)

@dataclass(frozen=True, order=True)
class Ref:
    graph_sha: str
    kind: str
    parcel: int
    ordinal: int

class Graph:
    def __init__(self, digest, decoded):
        self.digest = digest
        self.decoded = decoded

    @classmethod
    def load(cls, path, reader, pin):
        b = path.read_bytes()
        need(sha(b) == pin and b[:18] == b"(*$SIEMENS&^)NO_GO", "not the pinned lab MP0")
        need(sha(reader.read_bytes()) == READER_PIN, "wrong independent reader")
        spec = importlib.util.spec_from_file_location("h23_mp0_reader", reader)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return cls(pin, tuple(parcel(b, row, mod.read) for row in catalogue(b)))

    def resolve(self, ref, kind):
        need(kind in (S4,S5) and type(ref) is Ref and ref.kind == kind,"wrong graph reference kind")
        need(ref.graph_sha == self.digest,"stale graph reference")
        n,j=ref.parcel,ref.ordinal
        need(type(n) is int and type(j) is int and 0<=n<len(self.decoded) and j>=0,"invalid parcel/ordinal")
        p=self.decoded[n]
        if kind==S4:
            need(j in p["nodes"],"not an S4 head (continuation or absent)")
            return p["nodes"][j]
        need(j<min(0x1000,len(p["edges"])),"not an S5 edge")
        return p["edges"][j]

def issue(graph,binding,binding_pin,rd,data,provenance_pin):
    need(sha(canon(data))==provenance_pin and data.get("schema")=="h22-dual-rd-bindings-v1"
         and data.get("release")=="NO_GO","RD provenance pin or schema mismatch")
    require_binding(binding,graph.digest,binding_pin)
    pins=data["pins"]
    need(pins["rd_sha256"]==sha(rd) and pins["mp0_sha256"]==graph.digest
         and pins["source_sha256"]==binding["source_sha256"],"mixed RD/source/MP0 revisions")
    need(data["records_sha256"]==sha(canon(data["records"])),"RD occurrence list checksum")
    need(len(rd)>=94 and unpack_from("<H",rd,84)[0]==4,"not pinned logical RD")
    n=unpack_from("<I",rd,86)[0]
    need(n>0 and len(rd)==unpack_from("<I",rd,90)[0]==94+60*n,"invalid RD logical extent")
    graph_refs,out={},{}
    for ident,(source,copies) in binding["records"].items():
        need(ident==sha(canon(source)),"wrong full occurrence digest")
        for key,_ in copies:
            need(type(key) is int and 0<=key<2**32,"wrong S5 packed L0 key")
            need(key not in graph_refs,"S5 belongs to multiple occurrences")
            graph_refs[key]=ident
    physical=0
    for w,v,o,a,b,city,ri,wire in data["records"]:
        need(type(ri) is int and 0<=ri<n and type(city) is int
             and unpack_from("<I",rd,94+60*ri)[0]==city,"RD ordinal/city conflict")
        refs=tuple(sorted(Ref(graph.digest,S5,q,e) for q,e in wire))
        for ref in refs:
            graph.resolve(ref,S5)
        keys={(ref.parcel<<12)|ref.ordinal for ref in refs}
        need(keys<=graph_refs.keys(),"unbound physical key")
        ids={graph_refs[key] for key in keys}
        need(len(keys)==len(refs) and len(ids)==1,"RD copies fail unique occurrence")
        ident=ids.pop(); full,known=binding["records"][ident]
        need(full[:5]==[w,v,o,a,b] and keys=={k for k,_ in known},"incomplete or wrong occurrence copies")
        need(ident not in out,"RD occurrence repeated")
        out[ident]=[city,ri,[[r.kind,r.parcel,r.ordinal] for r in refs]]
        physical+=len(refs)
    need(len({x[1] for x in out.values()})==n,"unreferenced RD ordinal")
    manifest=dict(schema=SCHEMA,graph_sha256=graph.digest,occurrence_binding_sha256=binding_pin,
                  rd_sha256=sha(rd),rd_provenance_sha256=provenance_pin,records=out,
                  s8_emitted=False,iof_emitted=False,il_emitted=False,native_accepted=False,release="NO_GO")
    controls=[(i,v) for i,v in out.items() if [S5,19,24] in v[2]]
    return manifest,dict(schema=SCHEMA,graph_sha256=graph.digest,rd_sha256=sha(rd),occurrences=len(out),
                         physical_s5_refs=physical,rd_ordinals=n,manifest_sha256=sha(canon(manifest)),
                         control_19_24=controls,s8_emitted=False,iof_emitted=False,il_emitted=False,
                         native_accepted=False,release="NO_GO")

def request_successor(old_ref,old_graph,new_graph,identity,old_binding,new_binding,*,old_pin,new_pin):
    """Diagnostic S5 successor only, never an address anchor migration."""
    old_graph.resolve(old_ref,S5)
    require_binding(old_binding,old_graph.digest,old_pin)
    require_binding(new_binding,new_graph.digest,new_pin)
    record=old_binding["records"].get(identity)
    need(record is not None and identity==sha(canon(record[0])),"missing old source identity")
    key=(old_ref.parcel<<12)|old_ref.ordinal
    local=[heads for k,heads in record[1] if k==key]
    need(len(local)==1 and bool(local[0]),"old physical copy is not the requested occurrence")
    successor=new_binding["records"].get(identity)
    if successor is None:
        return "SOURCE_OCCURRENCE_DROPPED",None
    need(successor[0]==record[0],"source identity changed")
    eligible=[k for k,n in successor[1] if set(local[0])<=set(n)]
    if len(eligible)!=1:
        return "NO_UNIQUE_PHYSICAL_COPY_AFTER_OWNERSHIP_CHANGE",None
    p,n=divmod(eligible[0],4096); ref=Ref(new_graph.digest,S5,p,n)
    new_graph.resolve(ref,S5)
    return "S5_COPY_ONLY_NOT_ADDRESS_MIGRATION",ref

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for key in ("graph","reader","binding","rd","rd_provenance"):
        parser.add_argument(key,type=Path)
    parser.add_argument("--private-output",type=Path)
    args=parser.parse_args()
    g=Graph.load(args.graph,args.reader,NEW_GRAPH)
    m,e=issue(g,strict_json(args.binding.read_bytes()),NEW_BINDING,args.rd.read_bytes(),
              strict_json(args.rd_provenance.read_bytes()),NEW_RD_DATA)
    if args.private_output is not None:
        with args.private_output.open("xb") as f:
            f.write(canon(m)+b"\n")
    print(json.dumps(e,sort_keys=True,indent=2))

if __name__=="__main__":
    main()
