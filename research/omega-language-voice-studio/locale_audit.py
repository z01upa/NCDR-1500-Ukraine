"""Compare the pinned British and American LK841 local dictionaries without exposing entries."""
import argparse
import json
from pathlib import Path
from lk841_editor import load,format_tokens

def compare(index,gb,us):
    british,american=(load(index,src) for src in (gb,us))
    pairs=list(zip(british.rows,american.rows,strict=True))
    disp=[(x,y) for x,y in pairs if x.source!=y.source]
    normalize=lambda s:' '.join(s.casefold().split())
    editorial=sum(normalize(x.source)==normalize(y.source) for x,y in disp)
    return dict(index=british.index_sha256,gb=british.source_sha256,us=american.source_sha256,
                rows=len(pairs),identical=len(pairs)-len(disp),changed=len(disp),case_whitespace=editorial,
                substantive_by_text_normalization=len(disp)-editorial,
                control_mismatches=sum(format_tokens(x.source)!=format_tokens(y.source) for x,y in pairs),
                native_accepted=False)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('directory',type=Path); a=p.parse_args()
    print(json.dumps(compare(*[(a.directory/name).read_bytes() for name in
      ('dict_index.xml','dict_en-gb.xml','dict_en-us.xml')]),indent=2))
