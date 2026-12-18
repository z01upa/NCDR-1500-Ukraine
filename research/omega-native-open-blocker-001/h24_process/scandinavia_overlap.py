"""Held-out stock-only cross-parcel selector experiment. No hardware, live provider or writer."""
import argparse
import json
import struct
from pathlib import Path
from native_address import vm_factory, pin, parcel, table, normalize, collect, digest, ranges, split
from tools.NCDR224_INDEPENDENT_VERIFIER import read

SHA = {
    'SCZ.MP0': 'd80baf4f2227bd06d87f8815370b14f01562aa8e3bf491aa6db99cd0bfb4c97a',
    'SC.RD': 'ba7813d6f75ee4cb57f97394184287196010a1d4685dc5c214dbcd6abd70a4db',
    'SCZ.CTY': '3ea03c66c082a1a87e0aae68d860b1f5f08698b4e10f15d5036c68979d7bb75b',
}
P = (208, 13399)
ORDER = (208, 3347, 13392, 6696, 13394, 1674, 6699, 13399, 13400, 13403, 13405)
EDGE = (132, 81)
Q = 95

def need(ok, why):
    if not ok:
        raise ValueError(why)

def exact_oracle(buf,q):
    n=len(buf)//52
    exact_rows=[]
    for i in range(n):
        row=buf[52*i:52*(i+1)]
        selectors,bounds=ranges(row[8:])
        if any(mode!=3 and min(e)<=q<=max(e) and (mode==2 or q%2==mode) for mode,e in zip(selectors,bounds,strict=True)):
            key_i=struct.unpack_from('<I',row)[0]
            exact_rows.append({'row':i,'parcel':key_i>>12,'s5':key_i&4095,
                'matching_ranges':[{'selector':mode,'interval':list(e)}
                 for mode,e in zip(selectors,bounds,strict=True)
                 if mode!=3 and min(e)<=q<=max(e) and (mode==2 or q%2==mode)]})
    return exact_rows

def choose(f, node, out, stack, buf, q):
    n = len(buf)//52
    need(n>0 and 52*n==len(buf), 'invalid caller buffer')
    def setup(v):
        v.put(out, struct.pack('<IIII',0,999999,0,0xFEC0FFEE))
        v.put(stack+0x14,struct.pack('<II',node,n))
        v.put(stack+0x50,struct.pack('<I',out+12))
    v = f()
    result,_=v.run(buf,entry=0x101ea56,stop_at=0x101eb94,
        allowed=(0x101ea56,0x101eb92),setup=setup,output_size=16,budget=90000,
        abi=dict(r8=q,r11=out+8,r12=out+4,r13=out))
    exact,_,_,key=struct.unpack('<IIII',result)
    exact_rows=exact_oracle(buf,q)
    expect=None if not exact_rows else (exact_rows[0]['parcel']<<12)|exact_rows[0]['s5']
    need(exact==(expect is not None) and (not exact or key==expect),'isolated chooser differed from its strict context oracle')
    return {'exact':bool(exact),'parcel':key>>12 if exact else None,'s5':key&4095 if exact else None,'steps':v.steps,'host_exact_oracle':exact_rows}

def run(args):
    from ncdr_mac.zip1 import decode_bytes
    mp,rd,ct = (pin(args.db/n,sha) for n,sha in SHA.items())
    cty = decode_bytes(ct)[1]
    controls=((954510,955077,b'MANNERHEIM'),(954511,955078,b'MANNERHEIMIN'))
    for low, high, stem in controls:
        for i in (low, high):
            row = rd[94+60*i:94+60*(i+1)]
            city,=struct.unpack_from('<I',row)
            need(city==47076 and cty[128+178*city:164+178*city].split(b'\0',1)[0]==b'HELSINKI' and row[24:].split(b'\0',1)[0]==stem,'wrong explicitly pinned RD stem and city witness')
    raw=tuple(parcel(mp,i) for i in P)
    chords=[]
    for b,e in zip(raw,EDGE,strict=True):
        d=read(b)
        edge=d['edges'][e]
        need(all(not foreign for foreign,_ in edge['ends']),'do not compare reciprocal copies')
        chords.append(tuple(sorted(tuple(d['coordinates'][u]) for _,u in edge['ends'])))
    need(chords[0]!=chords[1], 'coincident endpoint-pair control')
    f,node,out,stack=vm_factory(args.modules,args.vm)
    normalized=[]
    for b in raw:
        p_tables=[]
        for s in (7,8):
            w,n=table(b,s)
            z,t=normalize(f,node,out,s,w,n)
            p_tables.append((w,n,z,t))
        need(table(b,9)[1]==0,'S9 in selected windows must be accounted for, not ignored')
        normalized.append(p_tables)
    report=[]
    for owner,negative,stem in controls:
        buffers=[]
        neg_counts=[]
        for i,p in enumerate(P):
            prior=None
            for s,(w,n,z,t) in zip((7,8),normalized[i],strict=True):
                _, prior=collect(f,node,out,stack,p,owner,s,z,w,n,initial=prior)
                neg,_=collect(f,node,out,stack,p,negative,s,z,w,n)
                neg_counts.append(neg['returned'])
            buffers.append(prior[0])
        need(not any(neg_counts),'same city/stem wrong owner is not a valid negative in these windows')
        per=[choose(f,node,out,stack,b,Q) for b in buffers]
        expected=[(a,b) for a,b in zip(P,EDGE,strict=True)]
        need([(d['parcel'],d['s5']) for d in per]==expected,'held-out target candidates drift')
        need(all(len(d['host_exact_oracle'])==1 and d['host_exact_oracle'][0]['matching_ranges']==
                 [{'selector':1,'interval':[Q,Q]}] for d in per),'expected one singleton odd result per native buffer')
        forward=choose(f,node,out,stack,buffers[0]+buffers[1],Q)
        reverse=choose(f,node,out,stack,buffers[1]+buffers[0],Q)
        need((forward['parcel'],forward['s5'])==expected[0] and (reverse['parcel'],reverse['s5'])==expected[1],'parcel order effect drifted')
        report.append(dict(city='HELSINKI',stem=stem.decode(),query=Q,rd=owner,
            matching_same_city_stem_wrong_rd=negative,wrong_rd_results=neg_counts,
            per_parcel=per,forward_manual_concat=forward,reverse_manual_concat=reverse,
            host_buffer_sizes=[len(b)//52 for b in buffers],native_buffer_sha256=[digest(b) for b in buffers]))
    full={}
    for owner,negative,_ in controls:
        choices=([owner, ORDER], [negative, (13394,)])
        for rd_id, admitted in choices:
            by_parcel={}
            for p in admitted:
                b=parcel(mp,p)
                prior=None
                for s in (7,8):
                    w,n=table(b,s)
                    stride=(7 if s==7 else 11)
                    if not any(split(w[j:j+stride])[2]==rd_id for j in range(0,len(w),stride)):
                        continue
                    z,_=normalize(f,node,out,s,w,n)
                    _,prior=collect(f,node,out,stack,p,rd_id,s,z,w,n,initial=prior)
                need(table(b,9)[1]==0, 'full ordered window has S9')
                if prior:
                    by_parcel[p]=prior[0]
            fullbuf=b''.join(by_parcel.values())
            if rd_id==owner:
                forward=choose(f,node,out,stack,fullbuf,Q)
                reverse=choose(f,node,out,stack,b''.join(reversed(by_parcel.values())),Q)
                need([(q['parcel'],q['s5']) for q in forward['host_exact_oracle']]==list(zip(P,EDGE,strict=True)),
                     'additional exact in ordered window')
                need((forward['parcel'],forward['s5'],reverse['parcel'],reverse['s5'])==(208,132,13399,81),
                     'full window selector differs')
            else:
                need(not exact_oracle(fullbuf,Q), 'wrong same city stem has exact #95')
                forward={'native_chooser_executed':False,'host_exact_oracle':[]}
                reverse=forward
            full[rd_id]={'admitted_parcels':admitted,'nonempty_parcels_in_forward_order':list(by_parcel),
                         'native_buffer_sha256':[digest(q) for q in by_parcel.values()],
                         'forward':forward,'reverse':reverse}
    return dict(scope='SCZ authentic S7/S8 parcel collectors; independently pinned spatial-window ordinals loaded by host; manual concatenation, not live provider/device order',
        pins=SHA,source_parcels=list(P),tested_distinct_all_local_edges=list(EDGE),cases=report,
        complete_spatial_window_caller_replay=full,
        native_provider_executed=False,native_destination=False,release='NO_GO')

if __name__=='__main__':
    p=argparse.ArgumentParser()
    for k in ('modules','vm','db'):p.add_argument(k,type=Path)
    print(json.dumps(run(p.parse_args()),sort_keys=True,indent=2))
