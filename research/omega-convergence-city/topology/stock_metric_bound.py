"""Stock S5 word census. No OEM words, bytes or geometry retained."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
import json,sys
from ncdr_mac.native_container import parts,inflate
from tools.NCDR224_INDEPENDENT_VERIFIER import read

raw=Path(sys.argv[1]).read_bytes()
pin=sha256(raw).hexdigest()
if pin!='73446b326e83b96c4886a4d4406d24135705876616918e9768ae02aa53769e6e':
    raise ValueError('not the exact stock sample')
_,rows,_,streams=parts(raw)
c=Counter()
lo=None
hi=None
for row,p in zip(rows,streams,strict=True):
    g=read(inflate(p,row[-2]))
    for e in g['edges']:
        w=e['length_word']
        lo=w if lo is None else min(lo,w)
        hi=w if hi is None else max(hi,w)
        c['all_S5']+=1
        c['zero_words']+=w==0
        c['words_1_to_3']+=1<=w<=3
        ends=e['ends']
        if any(f for f,i in ends):c['external']+=1
        else:
            (_,i),(_,j)=ends
            if g['coordinates'][i]==g['coordinates'][j]:
                if i==j:c['same_xy_same_key']+=1
                else:c['same_xy_distinct_key']+=1
            else:c['different_xy_local']+=1
print(json.dumps(dict(stock_sha256=pin,blocks=len(rows),counts=c,
    min_word=lo,max_word=hi,release='NO_GO',
    scope='Stock-sample distribution only, not a format lower bound or native route result'),indent=2,sort_keys=True))
