"""Test whether coarsening local map tangents can reconcile exact winding counterexamples.
Hypotheses only: unknown native scale, phase and author coordinates are not inferred."""
import sys,math,collections,json,struct,hashlib
from pathlib import Path
import mmap
def mapped(p):
 with p.open('rb') as f:return mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
def metrics(phi,bins):
    # Fractional offset tested at all breakpoints and interval interiors (radians transformed to turns).
    vals=[a*bins for a in phi];breaks=sorted(set([0,1]+[(-a)%1 for a in vals]));phases=[(a+b)/2 for a,b in zip(breaks,breaks[1:]) if b>a]
    def okay(z):
        k=[math.floor(a+z)%bins for a in vals]
        return sum(x<y for x,y in zip(k,k[1:]+k[:1]))<=1
    return okay(0),any(okay(z) for z in phases) or okay(0)
def run(base,work):
    sys.path.insert(0,str((base/'research/omega-native-open-blocker-001/map_factory_001').resolve()))
    import heldout_uk as h
    totals={}
    for f in sorted(work.glob('*.cw-cases')):
        key=f.name.split('.')[0];b=mapped(work/(key+'.MP0'));n=struct.unpack_from('<H',b,112)[0];pin=hashlib.sha256(b).hexdigest()
        wanted='73446b326e83b96c4886a4d4406d24135705876616918e9768ae02aa53769e6e' if key=='EUZ' else json.loads((base/'research/omega-native-open-blocker-001/map_factory_001'/f'original_cd_{key[-4:]}.json').read_bytes())['mp0_sha256']
        if pin!=wanted:raise ValueError('member mismatch')
        class I:decode=h.Image.decode
        im=I();im.mp=b;im.rows=list(h.CAT.iter_unpack(b[114:114+h.CAT.size*n]))
        cases=collections.defaultdict(list);z=collections.Counter()
        for row in f.read_text().splitlines():
            p,head=map(int,row.split());cases[p].append(head)
        for p,heads in cases.items():
            raw=im.decode(p);start=struct.unpack_from('<H',raw,16)[0];edges={i:(f,line,u,v) for i,f,_,_,line,u,v in h.parcel(im,p,checking=False)}
            for head in heads:
                at=start+10*head;d=raw[at]&15;wide=d>4;arms=struct.unpack_from('<'+'H'*d,raw,at+(4 if wide else 2));bits=raw[at+1] if wide else raw[at]>>4
                rays=[];center=None
                for i,s in enumerate(arms):
                    side=bits>>i&1;f,line,u,v=edges[s];assert not f&(4096<<side) and (u,v)[side]==head
                    pts=line[::-1] if side else line;x,y=pts[0];assert center in (None,(x,y));center=x,y
                    px,py=next(pt for pt in pts[1:] if pt!=(x,y));rays.append((px-x,py-y))
                z['exact_cw_counterexamples']+=1
                for proj,factor in [('raw',1),('local_cos',math.cos(y*math.pi/18000000))]:
                    phi=[(math.atan2(dy,factor*dx)/(2*math.pi))%1 for dx,dy in rays]
                    # Before testing quantization, verify that the independently calculated exact angular order fails.
                    assert sum(x<y for x,y in zip(phi,phi[1:]+phi[:1]))>1
                    for nbin in (16,32,64,128,256,512):
                        fixed,adapt=metrics(phi,nbin);prefix=f'{proj}_{nbin}_'
                        z[prefix+'fixed_phase_still_fails']+=not fixed;z[prefix+'any_phase_still_fails']+=not adapt
        totals[key]=dict(member_sha256=pin,counts=z)
    return dict(scope='Only originally non-tied and nonzero rays that already falsify strict clockwise order. Cyclic order of bins, ties arbitrary. any_phase is most permissive and lets each individual head choose its own phase: a surviving failure falsifies this entire specified bucket family. A rescued head is not a generative rule. Float angles; genuine equality not assumed.',editions=totals)
if __name__=='__main__':
    a,b,c=map(Path,sys.argv[1:]);c.write_text(json.dumps(run(a,b),sort_keys=True,indent=2)+'\n')
