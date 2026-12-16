"""Opt-in transformation of address keys, never OSM/source/S8 rows.

The caller must obtain relations from the pinned, independently verified PBF,
and retained rows from its already independently verified geometry report.
This adapter changes only lab address grouping; not evidence of native routing.
"""
import hashlib,json
from collections import defaultdict
from review_identity import witness

def digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':')).encode()).hexdigest()

def plan_aliases(names_by_way, retained_rows, label, relations, manifest, *, source_sha, relation_source_sha):
    if (manifest['source_sha256'],manifest['relation_source_sha256'])!=(source_sha,relation_source_sha):
        raise ValueError('source mismatch')
    if len({r['id'] for r in relations})!=len(relations):
        raise ValueError('duplicate relation identity')
    rows={}
    for w,i,u,v in retained_rows:
        if (w,i) in rows or u>=v: raise ValueError('invalid retained provenance')
        rows[w,i]=(u,v)
    retained={w for w,_ in rows}
    if retained != names_by_way.keys():raise ValueError('retained way coverage')
    lookup={}
    by_key=defaultdict(lambda:defaultdict(set))
    for w,n in sorted(names_by_way.items()):
        if n:
            k=label(n)
            by_key[k][n].add(w)
            lookup[w]=k
    admitted={}
    for auth in manifest['groups']:
        key=auth['key']
        if key in admitted or key not in by_key or len(by_key[key])<2:
            raise ValueError('unexpected or duplicate alias key')
        g=by_key[key]
        w,why=witness(key,g,relations,names_by_way,label)
        if w is None or w['outside_retained']:
            raise ValueError('alias not supported: '+why)
        if (w['relation_id'],w['relation_version'],w['canonical_name'])!=(auth['relation_id'],auth['relation_version'],auth['canonical_name']):
            raise ValueError('relation identity/version/name mismatch')
        touched=set(w['way_ids'])
        provenance=[[i,j,a,b] for (i,j),(a,b) in sorted(rows.items()) if i in touched]
        if digest(w['way_ids'])!=auth['retained_way_sha256'] or digest(provenance)!=auth['retained_segment_sha256']:
            raise ValueError('alias retained-way/segment change')
        admitted[key]=dict(w,way_segments=provenance)
    return dict(key_by_way=lookup, original_name_by_way=dict(names_by_way),
                admitted=admitted, unresolved=sorted(k for k,g in by_key.items() if len(g)>1 and k not in admitted))

def derive_manifest_fields(plan, counts):
    """Input to the existing detached-prefix spec, with fail-closed coverage.
    This must not be passed to a builder while unresolved groups remain.
    S8 encoder should continue using original retained rows, keyed via key_by_way.
    """
    if plan['unresolved']:raise ValueError('unresolved address collision')
    if set(counts)!=set(plan['key_by_way']): raise ValueError('named way coverage')
    totals=defaultdict(int)
    for w,n in counts.items():
        if n<=0:raise ValueError('empty member way')
        totals[plan['key_by_way'][w]]+=n
    return dict(totals)
