"""Neutral civilian source coverage only. The profile is a filled geographic envelope, not a road itinerary."""
import argparse, array, collections, hashlib, json, os, resource, shutil, subprocess, time
from pathlib import Path
PIN='e08b4a8f88711aea8d8c9fa89b4eb161708c79a9290e30a6aee5cf748853a881'
RECT={'kharkiv':(36.14,49.92,36.37,50.08),'pisochyn':(36.05,49.91,36.14,49.995),'dnipro':(34.88,48.35,35.2,48.55),'kryvyi-rih':(33.28,47.84,33.54,48.15)}
def sha(p):
    with open(p,'rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()
def mask():
    pts=sorted({(x,y) for a,b,c,d in RECT.values() for x in (a,c) for y in (b,d)})
    def half(seq):
        out=[]
        for x,y in seq:
            while len(out)>=2:
                (a,b),(c,d)=out[-2:]
                if (c-a)*(y-b)-(d-b)*(x-a)>0:break
                out.pop()
            out.append((x,y))
        return out[:-1]
    ring=half(pts)+half(reversed(pts));return {'type':'Polygon','coordinates':[ring+[ring[0]]]}
def profile(pbf,work,receipt,osmium,sparse=None):
    import osmium as pyosm
    work=Path(work); src=Path(pbf); out=Path(receipt)
    if src.stat().st_size!=888141800 or sha(src)!=PIN:raise ValueError('wrong source')
    if shutil.disk_usage(work.parent).free<2**30:raise OSError('insufficient private workspace')
    work.mkdir(parents=True,exist_ok=False); tt=time.monotonic()
    def call(*args,allow=(0,)):
        p=subprocess.run([osmium,*map(str,args)],env={**os.environ,'OSMIUM_POOL_THREADS':'1'},capture_output=True,text=True)
        if p.returncode not in allow:raise RuntimeError(p.stderr[-1000:])
        return p
    geom=mask(); maskfile=work/'profile.geojson';maskfile.write_text(json.dumps({'type':'Feature','properties':{},'geometry':geom}))
    full=work/'envelope.osm.pbf';roads=work/'neutral-highways-restrictions.osm.pbf'
    meta=None
    if sparse:
        pts=work/'mask-ring-e7.txt';pts.write_text(''.join(f'{round(x*1e7)} {round(y*1e7)}\n' for x,y in geom['coordinates'][0]))
        run=subprocess.run([sparse,src,pts,roads,work/'extract-quantity.json'],env={**os.environ,'OSMIUM_POOL_THREADS':'1'})
        if run.returncode: raise RuntimeError(f'sparse geographic selection exited {run.returncode}')
        meta=json.loads((work/'extract-quantity.json').read_text())
    else:
        call('extract','--no-progress','-s','smart','-S','types=restriction','-p',maskfile,'-o',full,src)
        call('tags-filter','--no-progress','-o',roads,full,'w/highway','r/type=restriction')
    info=json.loads(call('fileinfo','-e','-j',roads).stdout)
    class Topo(pyosm.SimpleHandler):
        def __init__(self):
            super().__init__();self.nodes={};self.parent=array.array('I');self.size=array.array('I');self.ways=0;self.occ=0;self.adj=0;self.isolated=0;self.rel=0;self.empty=0;self.seen=[set(),set(),set()];self.needed=[set(),set(),set()]
        def idx(self,n):
            k=self.nodes.get(n)
            if k is None:
                k=len(self.parent);self.parent.append(k);self.size.append(1);self.nodes[n]=k
            return k
        def root(self,x):
            while x!=self.parent[x]:
                self.parent[x]=self.parent[self.parent[x]];x=self.parent[x]
            return x
        def node(self,n):self.seen[0].add(n.id)
        def way(self,w):
            self.seen[1].add(w.id);self.needed[0].update(v.ref for v in w.nodes)
            if 'highway' not in w.tags:return
            self.ways+=1;last=None
            if len(w.nodes)<2:self.isolated+=1
            for v in w.nodes:
                self.occ+=1; cur=self.idx(v.ref)
                if last is not None:
                    self.adj+=1;a=self.root(cur);b=self.root(last)
                    if a!=b:
                        if self.size[a]<self.size[b]:a,b=b,a
                        self.parent[b]=a;self.size[a]+=self.size[b]
                last=cur
        def relation(self,r):
            self.seen[2].add(r.id)
            for m in r.members:self.needed['nwr'.index(m.type)].add(m.ref)
            if r.tags.get('type')=='restriction':self.rel+=1;self.empty+=int(not len(r.members))
    g=Topo();g.apply_file(str(roads))
    missing=[len(req-seen) for req,seen in zip(g.needed,g.seen)]
    # Public counts only. Never publish a locator for individual nodes, chokepoints or paths.
    res={'scope':'neutral-source-profile/LAB/NON_DRIVABLE','source_provider':'Geofabrik Ukraine; © OpenStreetMap contributors, ODbL-1.0','source_sha256':PIN,'source_bytes':src.stat().st_size,'snapshot_utc':'2026-12-19T21:20:56Z','old_profile_continuous':False,'separating_empty_latitude_bands_degrees':[[48.15,48.35],[48.55,49.91]],'old_windows':RECT,'new_profile':'filled convex envelope of four published city inspection rectangles; not a selected road, route or municipal boundary','envelope_contains_all_original_rectangles':True,'selection':('sparse three-pass qualified highway incidence + direct restrictions/typed members. Nested or over-2000-member restrictions explicitly held' if sparse else 'osmium smart/restriction')+'; touching ways retained whole, including portions outside; way crossing mask with no vertex in it not guaranteed', 'sparse_extractor':meta,'output_sha256':sha(roads),'output_bytes':roads.stat().st_size,'extract_counts':info['data']['count'],'referential_closure':{'implementation':'independent pyosmium stream: exact typed set difference on actual emitted objects','closed':not any(missing),'missing_unique_by_type':dict(zip(('node','way','relation'),missing))},'geometric_topology':{'road_ways':g.ways,'all_adjacent_node_pairs':g.adj,'referenced_distinct_node_ids':len(g.nodes),'undirected_components':sum(i==v for i,v in enumerate(g.parent)),'empty_or_single_node_ways':g.isolated,'restrictions':g.rel,'empty_restrictions':g.empty},'road_and_cartographic_semantics':'HELD: neither referential closure nor geometric connectivity proves directed access, a complete native MP0, matching physical search/FEA, or a route. No source reference is synthesized.','native':False,'drivable':False,'elapsed_s':round(time.monotonic()-tt,3),'worker_maxrss_kib':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}
    out.write_text(json.dumps(res,indent=2)+'\n')
if __name__=='__main__':
    p=argparse.ArgumentParser();[p.add_argument(x) for x in ('pbf','work','receipt','osmium')];p.add_argument('--sparse');profile(**vars(p.parse_args()))
