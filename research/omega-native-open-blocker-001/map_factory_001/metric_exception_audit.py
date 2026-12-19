#!/usr/bin/env python3
"""Read-only audit of ambiguous S10 modular delta lifts, not a metric writer."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
import math
from pathlib import Path
import struct
import numpy as np
from metric_exception_inputs import MEDIA, disc_member, layout, parcel, sources

P = 65536
RAD = math.pi / 18_000_000
X = 29918 / 8192
Y = 29819 / 8192

def minimum_l2(d):
    """Exact separable integer-square minimization under sum preservation."""
    d = list(map(int, d))
    updates = 0
    while True:
        lo = min(range(len(d)), key=d.__getitem__)
        hi = max(range(len(d)), key=d.__getitem__)
        if d[hi] - d[lo] <= P:
            return d, updates
        d[hi] -= P
        d[lo] += P
        updates += 1

def oppose_terminal(d):
    """Test a non-oracle restriction: shifts only against an opposed terminal."""
    d = list(map(int, d))
    updates = 0
    while len(d) > 1 and d[-1]:
        sign = 1 if d[-1] > 0 else -1
        i = min(range(len(d)-1), key=lambda i: sign*d[i])
        if sign*d[i] >= 0 or sign*(d[-1]-d[i]) <= P:
            break
        d[i] += sign*P
        d[-1] -= sign*P
        updates += 1
    return d, updates

def smooth(chords, lat):
    out = 0
    for x,y in chords:
        out += math.floor(math.hypot(x*X*math.cos((lat+y*0.5)*RAD), y*Y)+0.5)
        lat += y
    return out

def key(g):
    return sha256(b''.join(struct.pack('<ii', *xy) for xy in min(g,g[::-1]))).hexdigest()[:32]

def verdict(d):
    if d > 0: return 'over'
    if d < 0: return 'under'
    return 'exact'

class Stats:
    def __init__(self):
        self.n=self.exact=self.within1=self.within2=self.sa=self.sd=0
        self.m=-1
        self.worst=None
    def add_vec(self,ids,actual,est):
        if not len(ids): return
        err=est-actual
        ab=abs(err)
        self.n+=len(ids)
        self.exact+=int(np.count_nonzero(ab==0))
        self.within1+=int(np.count_nonzero(ab<=1))
        self.within2+=int(np.count_nonzero(ab<=2))
        self.sa+=int(ab.sum())
        self.sd+=int(err.sum())
        j=int(ab.argmax())
        if int(ab[j]) > self.m:
            self.m=int(ab[j])
            self.worst=list(map(int,[*ids[j],actual[j],est[j]]))
    def add(self,p,e,actual,est):
        er=est-actual;a=abs(er)
        self.n+=1;self.exact+=a==0;self.within1+=a<=1;self.within2+=a<=2
        self.sa+=a;self.sd+=er
        if a>self.m:
            self.m=a;self.worst=[p,e,actual,est]
    def info(self):
        return dict(n=self.n,exact=self.exact,within1=self.within1,within2=self.within2,
                    MAE=round(self.sa/self.n,10) if self.n else None,
                    mean_signed=round(self.sd/self.n,10) if self.n else None,
                    max_abs=self.m if self.n else None,witness=self.worst)

def audit(iso,ed,helpers,stride,omit=frozenset()):
    mp0=disc_member(iso,ed,helpers)
    rows=layout(mp0,helpers)
    groups=defaultdict(Stats)
    case_stats=defaultdict(Stats)
    ev=Counter()
    transitions=defaultdict(Counter)
    cases=[]
    sets=set()
    for p in range(0,len(rows),stride):
        recs=parcel(mp0,rows[p],p,helpers)
        if not recs:
            continue
        n=len(recs)
        ls=np.array([len(r[4])-1 for r in recs],np.int32)
        start=np.r_[0,np.cumsum(ls[:-1])]
        end=start+ls-1
        ids=np.column_stack((np.full(n,p,np.int32),[r[0] for r in recs]))
        W=np.asarray([q[3] for q in recs],dtype=np.int64)
        flags=np.asarray([q[1] for q in recs],dtype=np.uint16)
        a=np.empty((int(ls.sum()),2),np.int64)
        b=np.empty_like(a)
        for i,(_,_,_,_,g,_) in enumerate(recs):
            a[start[i]:end[i]+1]=g[:-1]
            b[start[i]:end[i]+1]=g[1:]
        d=b-a
        pred=np.add.reduceat(np.floor(np.hypot(d[:,0]*X*np.cos((a[:,1]+b[:,1])*(RAD/2)),d[:,1]*Y)+.5).astype(np.int64),start)
        groups['raw'].add_vec(ids,W,pred)
        closed=np.all(a[start]==b[end],axis=1)
        allzero=(np.add.reduceat(np.abs(d).sum(axis=1),start)==0)
        for label,mask in {
            'same_start_end_XY':closed,
            'all_XY_identical':allzero,
            'zero_stored':W==0,
            'one_stored':W==1,
            'up_to_8_stored':W<=8,
            'neighbors_positive_2_to_8':(W>=2)&(W<=8),
            'large_stored_ge_65536':W>=65536,
            'at_or_above_u16_max':W>=65535,
            'external_endpoint':(flags&0x3000)!=0,
            'exterior_both':(flags&0x3000)==0x3000,
            'N257_plus_vertices':ls>=256,
            'raw_abs_error_ge_100':np.abs(pred-W)>=100,
        }.items():
            groups[label].add_vec(ids[mask],W[mask],pred[mask])
        ev['exported_rows']+=n
        ev['all_XY_identical_positive_length']+=int(np.count_nonzero(allzero&(W>0)))
        ev['same_start_end_XY_positive_length']+=int(np.count_nonzero(closed&(W>0)))
        ev['raw_predicted_zero_positive_length']+=int(np.count_nonzero((pred==0)&(W>0)))
        ev['raw_predicted_positive_stored_zero']+=int(np.count_nonzero((pred>0)&(W==0)))
        ev['max_stored']=max(ev['max_stored'],int(W.max()))
        ev['max_vertices']=max(ev['max_vertices'],int(ls.max()+1))
        mask=np.any(np.maximum.reduceat(d,start,axis=0)-np.minimum.reduceat(d,start,axis=0)>P,axis=1)
        eligible=ls[mask]
        if len(eligible) and int(eligible.min())<2:
            raise AssertionError("single segment cannot receive endpoint-preserving lift")
        both=pred.copy()
        only_opposed=pred.copy()
        for i in np.flatnonzero(mask):
            e,f,op,L,g,_=recs[i]
            dd=d[start[i]:end[i]+1].tolist()
            x,y=map(list,zip(*dd))
            raw=smooth(dd,g[0][1])
            if raw!=int(pred[i]):
                raise AssertionError('scalar-vs-vector canonical prediction mismatch')
            xxx,xx=minimum_l2(x)
            yyy,yy=minimum_l2(y)
            ox,oxn=oppose_terminal(x)
            oy,oyn=oppose_terminal(y)
            assert xx+yy and sum(xxx)==sum(ox)==sum(x) and sum(yyy)==sum(oy)==sum(y)
            assert all((u-v)%P==0 for u,v in zip(xxx,x))
            assert all((u-v)%P==0 for u,v in zip(yyy,y))
            L0,L1,L2=map(int,[raw,smooth(zip(xxx,yyy),g[0][1]),smooth(zip(ox,oy),g[0][1])])
            both[i]=L1;only_opposed[i]=L2
            k=key(g);exact=min(g,g[::-1]);sets.add(exact)
            included=exact not in omit
            for sub in ['all_eligible', 'seen_in_bnl' if not included else 'not_seen_in_bnl',
                         'opaque_00000400' if op==0x400 else 'opaque_other',
                         'S5_flag_low_nibble_'+format(f&15,'X'),
                         'last_delta_at_least_65536' if max(map(abs,dd[-1]))>=P else 'last_delta_below_65536']:
                for name,est in (('raw',L0),('minimum_L2',L1),('oppose_terminal',L2)):
                    case_stats[sub+':'+name].add(p,e,L,est)
                    cmp=abs(est-L)-abs(L0-L)
                    transitions[sub+':'+name]['better' if cmp<0 else 'worse' if cmp>0 else 'unchanged']+=1
                    transitions[sub+':'+name][verdict(est-L)]+=1
            if (p,e) in {'BNL':{(3409,1),(3931,2)}, 'SC':{(4745,4),(4745,1),(9324,2)}}.get(ed,set()):
                ev['named_case_count']+=1
            cases.append(dict(parcel=p,edge=e,flags=f'{f:04x}',opaque=f'{op:08x}',vertices=len(g),
                decoded_shape_digest128=k, stored=L, raw=L0,minimum_L2=L1, oppose_terminal=L2,
                transfers_xy=[xx,yy],opposed_transfers_xy=[oxn,oyn], terminal_abs=list(map(abs,dd[-1]))))
        groups['all_minimum_L2'].add_vec(ids,W,both)
        groups['all_oppose_terminal'].add_vec(ids,W,only_opposed)
    cases.sort(key=lambda q:(-abs(q['raw']-q['stored']),q['parcel'],q['edge']))
    return dict(source=ed,iso_sha256=MEDIA[ed][0],mp0_sha256=MEDIA[ed][3],
               parcels=len(rows),stride=stride,totals=ev,
               groups={k:v.info() for k,v in sorted(groups.items())},
               eligible_groups={k:v.info() for k,v in sorted(case_stats.items())},
               raw_deltas_relative_to_each_lift=transitions,cases=cases),sets

def run(bnl,sc,reader,shape,root,stride=1):
    h=sources(root,reader,shape)
    w,k=audit(bnl,'BNL',h,stride)
    s,z=audit(sc,'SC',h,stride,k)
    return dict(BNL=w,SC=s,shared_eligible_exact_shape_keys=len(k&z),
        scope='read-only analysis of exact original rows, no OEM writer contract/acceptance',
        lift_rule='candidate models consume decoded XY only, never fit to stored lengths',
        note='not_seen_in_bnl means exact canonical decoded shape absent among lift-eligible BeNeLux rows',
        release='NO_GO')

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for label in ('bnl','sc','reader','shape','root'):
        parser.add_argument(label,type=Path)
    parser.add_argument('--stride',type=int,default=1)
    parser.add_argument('--compact',action='store_true')
    opt=parser.parse_args()
    assert opt.stride>=1
    if not opt.compact:
        print(json.dumps(run(opt.bnl,opt.sc,opt.reader,opt.shape,opt.root,opt.stride),indent=2,sort_keys=True))
    else:
        helpers=sources(opt.root,opt.reader,opt.shape)
        a,k=audit(opt.bnl,'BNL',helpers,opt.stride)
        b,z=audit(opt.sc,'SC',helpers,opt.stride,k)
        out={"shared_exact_candidate_shapes":len(k&z)}
        for ed,v in (("BNL",a),("SC",b)):
         stats={}
         for key in ('all_eligible','seen_in_bnl','not_seen_in_bnl','opaque_other'):
          for name in ('minimum_L2','oppose_terminal','raw'):
           q=key+':'+name
           if q in v['eligible_groups']: stats[q]=(v['eligible_groups'][q],v['raw_deltas_relative_to_each_lift'][q])
         cls={}
         for row in v['cases']:
          f=int(row['flags'],16)&15
          cls[f]=cls.get(f,0)+1
         pairs={'BNL':{(3409,1),(3931,2),(848,242)},'SC':{(4745,4),(4745,1),(9324,2),(2385,1)}}[ed]
         witnesses=[x for x in v['cases'] if (x['parcel'],x['edge']) in pairs]
         for key in ('minimum_L2','oppose_terminal'):
          witnesses.append(max(v['cases'],key=lambda x:abs(x[key]-x["stored"])-abs(x["raw"]-x["stored"])))
         out[ed]=dict({k:v[k] for k in ('source','iso_sha256','mp0_sha256','parcels','totals','groups')}, stats=stats, classes=cls,
           witnesses=witnesses, all_receipt_sha=__import__("hashlib").sha256(json.dumps(v,sort_keys=True,separators=(',',':')).encode()).hexdigest(), lifted_physical_rows=len(v['cases']))
        print(json.dumps(out,sort_keys=True,separators=(',',':')))
