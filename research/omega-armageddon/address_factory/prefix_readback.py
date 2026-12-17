"""Independently verify trie intervals and search the exact logical RD/RL corpus."""
from collections import Counter
from hashlib import sha256
from struct import Struct, unpack_from

ROW=Struct('<BIBII')


def need(flag,msg):
    if not flag:
        raise ValueError(msg)


def check_trie(rt,rl,rd,independent_keys):
    keys=tuple(independent_keys)
    n=len(keys)
    need(n>0 and tuple(sorted(set(keys)))==keys and
         all(type(k) is bytes and 0<len(k)<=36 and all(32<=c<127 for c in k) for k in keys),
         'invalid reviewed address domain')
    need(len(rt)>=106 and len(rl)==94+61*n and len(rd)==94+60*n,
         'unexpected logical search extents')
    need(unpack_from('<HII',rt,84)==(22,0,len(rt)) and
         unpack_from('<HII',rl,84)==(21,n,0) and
         unpack_from('<HII',rd,84)==(4,n,len(rd)),'unexpected logical search headers')
    lo,hi,m=unpack_from('<III',rt,94)
    need((lo,hi)==(0,n-1) and m>0 and len(rt)==106+ROW.size*m,'RT root extent')
    for i,key in enumerate(keys):
        rr,dr=94+61*i,94+60*i
        need(unpack_from('<I',rl,rr)[0]==i and unpack_from('<I',rd,dr)[0]==0 and
             rl[rr+7:rr+53]==key.ljust(46,b'\0') and rd[dr+24:dr+60]==key.ljust(36,b'\0'),
             'RL/RD city or street identity mismatch')
    raw=tuple(ROW.iter_unpack(rt[106:]))
    visited=set()
    prefix_ranges={}
    counts=Counter()
    pending=[(0,b'',False,0,n)]
    while pending:
        idx,prefix,ended,expected_at,expected_total=pending.pop()
        need(idx not in visited and 0<=idx<m, 'reused trie row')
        visited.add(idx)
        ch,at,children,start,length=raw[idx]
        need((start,length)==(expected_at,expected_total) and start+length<=n
             and length>0,'wrong trie interval')
        matches=keys[start:start+length]
        need(all(k.startswith(prefix) for k in matches),'prefix disagrees with corpus')
        if not idx:
            need(ch==42 and not ended,'root tag')
        elif ended:
            need(ch==0 and length==1 and matches[0]==prefix and not children,'invalid exact-prefix terminal')
            counts['exact_prefix_terminals']+=1
        else:
            need(prefix and ch==prefix[-1],'wrong trie character')
        if not ended:
            need(prefix not in prefix_ranges,'duplicated prefix path')
            prefix_ranges[prefix]=(start,length)
        if not children:
            need(at==0 and length==1,'ambiguous leaf')
            continue
        need(not ended and at>idx and at+children<=m, 'invalid child span')
        cursor=start
        prev=-1
        for j in range(at,at+children):
            char,_,_,child_start,child_count=raw[j]
            need(char>prev and child_start==cursor and child_count>0 and cursor+child_count<=start+length,
                 'children do not partition parent')
            pending.append((j,prefix+bytes([char]) if char else prefix,
                            char==0,child_start,child_count))
            prev=char
            cursor+=child_count
        need(cursor==start+length,'gap in trie partition')
    need(len(visited)==m,'unreachable trie row')

    def lookup(query,exact):
        # Prefixes after a compressed singleton are filtered by that full RL name.
        short=query
        while short not in prefix_ranges:
            short=short[:-1]
        a,b=prefix_ranges[short]
        return tuple(i for i in range(a,a+b) if
                     (keys[i]==query if exact else keys[i].startswith(query)))

    independent={}
    for i,key in enumerate(keys):
        for j in range(1,len(key)+1):
            independent.setdefault(key[:j],[]).append(i)
        need(lookup(key,True)==(i,),'wrong exact address query')
    for candidate,expected in independent.items():
        need(lookup(candidate,False)==tuple(expected),'wrong prefix result')
    negatives=set()
    for key in keys:
        for bad in (key+b'#', b'#'+key):
            if bad not in independent:
                negatives.add(bad)
    need(negatives and all(not lookup(x,False) and not lookup(x,True) for x in negatives),
         'false positive on absent queries')
    return dict(rows=m, exact_queries=n, unique_prefix_queries=len(independent),
                negative_queries=len(negatives), exact_prefix_terminals=counts['exact_prefix_terminals'],
                logical_sha256={k:sha256(x).hexdigest() for k,x in dict(RT=rt,RL=rl,RD=rd).items()},
                native_accepted=False,release='NO_GO')
