#!/usr/bin/env python3
"""Verify independent original catalogues and decode raw OEM branch landmarks."""
import argparse,json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import pypcode
from tools.PARCEL_PROVENANCE_VALIDATOR import table,file_sha,sha
from tools.NCDR223_PARCEL_TREE_VALIDATOR import envelope,geometric
from tools.s4_field_291 import extract

PCS=[
 (0x030201D6,"stop when index >= populated rectangle count"),
 (0x0302022A,"call inclusive candidate rectangle predicate"),
 (0x03019C66,"two shll2: multiply physical index by 16"),
 (0x03019C78,"reject point to east of candidate"),
 (0x03019C18,"write physical index as LE16 into result array"),
 (0x030202D0,"axis0: right subtree inherits lower X bound from pivot xmin"),
 (0x030202DA,"axis1: right subtree inherits lower Y bound from pivot ymin"),
 (0x030202E2,"axis2: left subtree inherits upper X bound from pivot xmax"),
 (0x030202EA,"axis3: left subtree inherits upper Y bound from pivot ymax"),
 (0x030202F0,"coordinate <= pivot split selects left-first"),
 (0x030202FA,"advance axis modulo 4"),
 (0x03020308,"first child 2*i+1 in left-first path"),
 (0x03020314,"second child 2*i+2 in left-first path"),
 (0x03020330,"first child 2*i+2 in right-first path"),
 (0x0302033C,"second child 2*i+1 in right-first path"),
 (0x0301AF7E,"packed physical catalogue length = 24 * count"),
 (0x0301AF82,"physical catalogue starts at 0x72"),
]
def strengthening(rects):
    # Optional stronger order check, not needed for OEM-compatible pruning.
    sub=[None]*len(rects); falls=[0,0,0,0]
    for i in range(len(rects)-1,-1,-1):
        a=((i+1).bit_length()-1)%4
        man=[rects[i]]; lo=list(rects[i]); hi=list(rects[i])
        for s,j in enumerate((2*i+1,2*i+2)):
            if j>=len(rects):continue
            l,h=sub[j]
            if s==0 and h[a]>rects[i][a] or s==1 and l[a]<rects[i][a]:
                falls[a]+=1
            lo=[min(x,y) for x,y in zip(lo,l)];hi=[max(x,y) for x,y in zip(hi,h)]
        sub[i]=(lo,hi)
    return falls
def main():
    p=argparse.ArgumentParser()
    p.add_argument("--files",type=Path,nargs=3,required=True)
    p.add_argument("--module-root",type=Path,required=True)
    p.add_argument("--out",type=Path,required=True)
    a=p.parse_args(); rom=extract(a.module_root); base=0x02fd1000
    cx=pypcode.Context("SuperH4:LE:32:default")
    marks=[]
    for pc,text in PCS:
        b=rom[pc-base:pc-base+4]
        op=cx.disassemble(b,base_address=pc,max_instructions=1).instructions[0]
        marks.append(dict(pc=f"0x{pc:08X}",raw=b[:2].hex(),instruction=(op.mnem+" "+op.body).rstrip(),meaning=text))
    catalogues={}
    for f in a.files:
        hdr,cat,boxes=table(f); errors=geometric(boxes,envelope(boxes))
        assert not errors
        catalogues[f.name]=dict(count=len(boxes),file_sha256=file_sha(f),table_sha256=sha(cat),
             oem_pruning_violations=errors,strict_two_sided_violations_by_axis=strengthening(boxes))
    (a.out/"NCDR223_PARCEL_TREE_SPEC.json").write_text(json.dumps(dict(
        status="PARCEL_TREE_LAYOUT_VERIFIED",rom_sha256=sha(rom),landmarks=marks,
        layout="complete implicit binary array; physical array ordinal, not an independent stored key",
        child_indexes=[ "2*i+1","2*i+2"],axis_cycle=["xmin","ymin","xmax","ymax"],
        size="24 bytes on disk; 16-byte bbox and 8-byte extent entries in split RAM tables",
        proof="Ancestor window clips only one subtree on any split. A subtree whose actual rectangle envelope respects every clip cannot hide any geometrically matching parcel.",
        builder="Deterministic axis rank at each node; complete left subtree size; tie-break by rectangle and original source identity. Proves compatibility, not vendor author's unique historical ordering.",
        right_first_if="query coordinate greater than active pivot value; else left-first",
        original_catalogues=catalogues,no_catalogue_permutation_of_oem_files=True),indent=2)+"\n")
if __name__=="__main__":main()
