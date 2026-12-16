"""Read-only aggregate MP0 structural comparison; no route execution or resource output."""
import collections as C
import json
import sys
from pathlib import Path
from tools import PARCEL_PROVENANCE_VALIDATOR as container
from tools.NCDR224_INDEPENDENT_VERIFIER import read


def reciprocal(copies):
    count=C.Counter()
    for directions in copies.values():
        copies_for_pair=[directions.get(x,[]) for x in (0,1)]
        if not all(copies_for_pair):
            count['one_sided_groups']+=1
        elif list(map(len,copies_for_pair))!=[1,1]:
            count['ambiguous_groups']+=1
        else:
            (a,),(b,)=copies_for_pair
            count['unambiguous_coordinate_pairs']+=1
            count['equal_words' if a==b else 'different_words']+=1
    return count


def audit(path):
    _,catalog,boxes=container.table(path)
    coordinates=C.defaultdict(set)
    outgoing=[]
    flags, failures, lengths=C.Counter(),C.Counter(),C.Counter()
    default_n=0
    for i in range(len(boxes)):
        try:
            meta,z=container.row_at(path,catalog,i)
            g=read(container.inflate(z,meta['raw_size']))
        except ValueError as exc:
            failures[str(exc)]+=1
            continue
        for idx in g['nodes']:
            pt=g['coordinates'][idx]
            coordinates[pt].add((i,idx))
        for e in g['edges']:
            f=e['flags']; w=e['length_word']
            flags[f'{f:04x}']+=1
            lengths['zero' if w==0 else 'one' if w==1 else 'larger']+=1
            default_n+= f==0 and e['opaque']==bytes.fromhex('0000ffff')
            local=[]; foreign=[]
            for ext,idx in e['ends']:
                (foreign if ext else local).append(
                    g['secondary' if ext else 'coordinates'][idx])
            if len(foreign)==1:
                outgoing.append((i,local[0],foreign[0],w))
    pairs=C.defaultdict(lambda:C.defaultdict(list))
    skipped=C.Counter()
    for i,a,b,w in outgoing:
        if len(coordinates[a])!=1 or len(coordinates[b])!=1:
            skipped['nonunique_or_missing_coordinate']+=1;continue
        (j,_),=coordinates[b]
        if i==j:
            skipped['same_block_at_foreign_coord']+=1;continue
        pairs[tuple(sorted((a,b)))][int(a>b)].append(w)
    return dict(sha256=container.file_sha(path),blocks=len(boxes),reader_failures=failures,
                flags=flags,metric_words=lengths,zero_flags_default_opaque=default_n,
                foreign_records=len(outgoing),reciprocal_skip=skipped,reciprocal=reciprocal(pairs),
                scope='Independent byte structure only, reciprocal word comparison uses unambiguous coordinates; not traffic or native routing proof')


if __name__=='__main__':
    print(json.dumps([audit(Path(x)) for x in sys.argv[1:]],sort_keys=True,indent=2))
