"""Compare two capture-bound Delft menu readings with independently decoded stock IL."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from struct import unpack_from
import sys
import unicodedata

HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(HERE),str(HERE.parent),str(HERE.parents[2])]
from capture_review import check
from station import DIRECTIONS, list_result, review
from iof.descriptor import pinned_owner, ExplicitOwner, ImplicitOwner
from iof.header_pair import header_checks
from src.readers.ncdx_container import read_index, iter_decoded_blocks

RD='b29a7781ce0989b3beab49c2801010f83ba0b61b210937b9d911cc57556cc828'
IOF='dc939fad5219c3b6768016171600281a98dc7bc83861fc2cbb4fc5e7c8f36cf4'
IL='7f878074c71fd87780ccb0e1b4efdf777d2d711fd596c7d5620f91887e41eb9d'


def normalized(s):
    if type(s) is not str:
        return ''
    s=' '.join(unicodedata.normalize('NFC',s).upper().split())
    return 'BAGIJNHOF' if s=='BAGIJN HOF' else s


def stock_rows(rd,io,il):
    if sha256(il).hexdigest()!=IL:
        raise ValueError('wrong original IL revision')
    owners,_=header_checks(rd,io,il)
    explicit,implicit=[pinned_owner(rd,io,i,rd_sha256=RD,io_sha256=IOF) for i in (357959,357935)]
    if not isinstance(explicit,ExplicitOwner) or not isinstance(implicit,ImplicitOwner):
        raise ValueError('wrong original Delft descriptor modes')
    lo=explicit.offset
    if (lo,explicit.represented_rows)!=(9629560,24):
        raise ValueError('wrong explicit Delft boundary')
    hi=len(il)
    for i in range(explicit.owner+1,owners):
        start,count=unpack_from('<IH',io,94+6*i)
        if start:
            if count&0x8000 or start<=lo:
                raise ValueError('invalid following explicit span')
            hi=start
            break
    observations=[]
    seen=set()
    for _ in range(explicit.represented_rows):
        if lo+12>hi:
            raise ValueError('truncated Delft IL row')
        target,head=unpack_from('<II',il,lo)
        end=il.index(0,lo+11,min(lo+57,hi))
        label=normalized(il[lo+11:end].decode('cp1252'))
        if not label or target in seen or target==explicit.owner or target>=owners:
            raise ValueError('invalid explicit label or target')
        seen.add(target)
        observations.append((target,head,label))
        lo=end+1
    if lo!=hi or observations[0]!=(357935,22638725,'BAGIJNHOF'):
        raise ValueError('stock Delft control differs')
    return tuple(x[2] for x in observations)


def capture_rows(scan,owner,target):
    if (type(scan) is not dict or scan.get('first_visible') is not True
            or scan.get('last_visible') is not True):
        return None
    ctx=scan.get('reviewed_context')
    if (type(ctx) is not dict or tuple(normalized(ctx.get(k)) for k in ('city','owner','menu'))
            != ('DELFT',normalized(owner),'INTERSECTION')):
        return None
    if list_result(scan,target)=='UNKNOWN':
        return None
    rows=[]
    for p in scan['pages']:
        new=tuple(normalized(s) for s in p['rows'])
        overlap=len(rows)-p['start']
        if overlap and tuple(rows[-overlap:])!=new[:overlap]:
            return None
        rows.extend(new[overlap:])
    return tuple(rows)


def compare(data,stored):
    review(data)
    if type(stored) is not tuple or not stored or any(not isinstance(s,str) or not s for s in stored):
        raise ValueError('stock reference labels required')
    result={}
    for direction in DIRECTIONS:
        owner,target=direction.split(' → ')
        mode='EXPLICIT_STORED' if direction==DIRECTIONS[0] else 'IMPLICIT_RULE_UNVERIFIED'
        lists=[]
        for i,s in enumerate(data['sessions']):
            scans=s.get('intersections')
            opened=s.get('stock_open_observed') is True and (not i or data.get('stock_close_observed') is True)
            lists.append(capture_rows(scans.get(direction),owner,target) if opened and type(scans) is dict else None)
        sizes=[None if v is None else len(v) for v in lists]
        status='INCOMPLETE' if None in lists else 'UI_LIST_CHANGED' if lists[0]!=lists[1] else 'REPEATED_LABEL_LIST'
        hit=None
        relation='NOT_COMPARABLE' if mode=='EXPLICIT_STORED' else 'NO_IMPLICIT_EXPECTED_LIST'
        if status=='REPEATED_LABEL_LIST':
            hit=normalized(target) in lists[0]
            if mode=='EXPLICIT_STORED':
                relation=('MATCHED_STORED_LABEL_ORDER' if lists[0]==stored else
                          'MATCHED_STORED_MULTISET_DIFFERENT_ORDER' if Counter(lists[0])==Counter(stored) else
                          'DIFFERS_FROM_STORED_LABEL_MULTISET')
        result[direction]=dict(storage_mode=mode,complete_ui_counts=sizes,status=status,
                               repeated_target_label_visible=hit,stored_comparison=relation)
    return dict(directions=result,scope='TRANSCRIPT_LABEL_COMPARISON_ONLY',
                implicit_generation_verified=False,physical_head_verified=False,native_accepted=False,release='NO_GO')


def logical(path):
    with path.open('rb') as stream:
        index=read_index(stream)
        return b''.join(block for _,block in iter_decoded_blocks(stream,index,page_profile='native_equal_size_stored'))


if __name__=='__main__':
    try:
        _,folder,pin,rd,io,il=sys.argv
        stored=stock_rows(Path(rd).read_bytes(),logical(Path(io)),logical(Path(il)))
        print(json.dumps(check(Path(folder),pin,observation=lambda data:compare(data,stored)),ensure_ascii=False))
    except (ValueError,TypeError,OSError,KeyError) as exc:
        print('NO_GO:',exc,file=sys.stderr)
        sys.exit(2)
    sys.exit(3)
