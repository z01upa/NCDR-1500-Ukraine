"""Decode O26 bound S0/S5, FEA cells and RT/RL without reopening loose member paths."""
import argparse, hashlib, io, json, os, struct, sys
from pathlib import Path
from types import SimpleNamespace
from catalog_provider import Catalog,check
from edition_session_026 import EditionSession

class MemberPath:
    """Narrow file-like interface needed by the unmodified FEA cell reader."""
    def __init__(self,s,g,b):
        self.s,self.g,self.b=s,g,b
    def open(self,mode):
        check(mode=='rb','read-only');return io.BufferedReader(self.s.open(self.b.key,self.g))
    def stat(self):return SimpleNamespace(st_size=self.b.size)

def run(checkout, bundles):
    os.environ['OMEGA026_BASE']=str(checkout)
    tree=checkout/'research/omega-native-open-blocker-001'
    sys.path[:0]=[str(tree/'omega_absolute_026/geometry'),str(tree/'omega_absolute_026/navigation'),str(tree/'omega_absolute_018/resources')]
    from native_fields_026 import support
    from read_strokes import cells
    from search_read_018 import text_slot,trie_read,lookup
    prev=None; rows=[];gen=0
    with EditionSession() as ses:
        for root,pin in bundles:
            manifest=root/'OFFLINE-EDITION.json'
            with Catalog.directory(root,manifest,pin) as cat:
                # Select keys by path only within the already pinned offline manifest.
                keys={row['path']:cat.bind(row['key']) for row in json.loads(manifest.read_bytes())['files']}
                if prev is not None:
                    try: ses.replace(cat,[prev],gen)
                    except ValueError as e: check('foreign edition' in str(e),'wrong refusal')
                    else:raise AssertionError('foreign member accepted')
                gen=ses.replace(cat,keys.values(),gen)
                paths={p:MemberPath(ses,gen,b) for p,b in keys.items()}
                def read(n):
                    with paths[n].open('rb') as f:return f.read()
                F,R,N='fields.NON_DRIVABLE/','search.NON_DRIVABLE/','strokes.NON_DRIVABLE/'
                meta=json.loads(read(F+'BUILD.json')); way=meta['way_id']
                points,_=support('reader').s0(read(F+'S0.runs'),len(meta['node_ids']))
                edges=list(struct.iter_unpack('<HHI',read(F+'S5.fields')))
                expect={}
                for row in meta['edges']:
                    a,b,d=edges[row['slot']]
                    check(support('decimal').independent(points[a],points[b])==d,'S5 metric')
                    expect[row['key']]=(*points[a],*points[b])
                manifest=json.loads(read(N+'manifest.json'))
                check(manifest['way_id']==way and manifest['geometry_sha256']==meta['geometry_sha256'],'cross-domain physical identity')
                binds={(o,i):k for o,i,k in map(json.loads,read(N+'bindings.jsonl').splitlines())}
                shapes={binds[o,i]:xy for o,i,xy in cells(paths[N+'TYPE20.NON_DRIVABLE.labparts'],manifest)}
                check(shapes==expect and len(expect)==len(edges)==len(binds),'oriented field/cell mismatch')
                words=tuple(text_slot(r[0]) for r in struct.iter_unpack('46s',read(R+'RL-LABELS.fragment')))
                nodes=trie_read(read(R+'RT-NODES.fragment'),words)
                searched=b'KOSMICHNA STREET'; found=lookup(nodes,words,searched,exact=True)
                check([words[i] for i in found]==[searched],'real H26 term missing')
                prev=keys[R+'RL-LABELS.fragment']
                rows.append(dict(edition_sha256=pin,admitted=len(keys),way_id=way,oriented_s5_to_fea=len(shapes),lexical_slots=len(words),trie_nodes=len(nodes),exact_term=searched.decode(),matched_slot=list(found),term_is_region_wide=True,source_sha256=meta['source_sha256'],graphic_cells=manifest['occupied_cells']))
    return dict(schema='ncdr.026.transactional-h26-handoff/1',rows=rows,
                second_edition_rejected_foreign_name_slot_token=True,native_session=False,
                release='BLOCKER 001 / NO_GO')
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('checkout',type=Path);p.add_argument('--bundle',nargs=2,action='append',required=True)
    a=p.parse_args();check(len(a.bundle)==2 and a.bundle[0][1]!=a.bundle[1][1],'two different editions required')
    print(json.dumps(run(a.checkout,[(Path(d),pin) for d,pin in a.bundle]),indent=2,sort_keys=True))
