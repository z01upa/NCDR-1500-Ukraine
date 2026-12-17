"""Detached long S4 native-candidate probe; original record fields stay local."""
from pathlib import Path
import hashlib, json, struct, sys
from tools.NCDR224_NATIVE_PARCEL_WRITER import encode_s0_runs
from tools.NCDR224_INDEPENDENT_VERIFIER import read
from tools.s4_field_291 import VM,extract
from ncdr_mac.native_container import parts,inflate

if not __debug__:raise RuntimeError('assertions required')
sha=lambda b:hashlib.sha256(b).hexdigest()
rom=extract(Path(sys.argv[1]))
stock=Path(sys.argv[2]).read_bytes()
assert sha(stock)=='73446b326e83b96c4886a4d4406d24135705876616918e9768ae02aa53769e6e'
_,rows,_,streams=parts(stock)
outcome=[]
for d,p,i in [(5,1,283),(6,3,31),(7,572,414)]:
    g=read(inflate(streams[p],rows[p][-2]))
    n=g['nodes'][i]
    assert len(n['prefix'])==4 and len(n['refs'])==d and g['coordinates'][i+1]==g['coordinates'][i]
    mask=n['prefix'][1]
    order=list(reversed(range(d)))
    center=n['prefix']+struct.pack('<'+'H'*d,*order)+n['suffix']
    leaves=[]
    edges=[None]*d
    for slot,index in enumerate(order):
        side=(mask>>slot)&1
        leaf=slot+2
        edges[index]=struct.pack('<HHBBHHI',0,0,255,255,*((leaf,0) if side else (0,leaf)),101+3*index)
        leaves.append(struct.pack('<BB4H',1|((1-side)<<4),0,index,0,0,0))
    xy=[(100,100),(100,100)]+[(101+k,120+k) for k in range(d)]
    sec=[encode_s0_runs([xy]),b'',b'',b'',center+b''.join(leaves),b''.join(edges)]+[b'']*5
    counts=[d+2,0,0,0,d+2,d,0,0,0,0,0]
    offset=46
    directory=bytearray()
    for s,k in zip(sec,counts,strict=True):
        directory+=struct.pack('<HH',offset,k)
        offset+=len(s)
    fixture=bytes(directory)+bytes(2)+b''.join(sec)
    readback=read(fixture)
    assert readback['coordinates']==xy and readback['nodes'][0]['refs']==order and 1 not in readback['nodes']
    assert [r['length_word'] for r in readback['edges']]==[101+3*i for i in range(d)]
    guide=VM(rom).run(center)[0]
    keys=[struct.unpack_from('<I',guide,20+4*k)[0]&4095 for k in range(d)]
    assert keys==order
    negative=center[:4+2*d]+struct.pack('<'+'H'*(8-d),*range(8-d))
    assert VM(rom).run(negative)[0]==guide
    slot=d//2
    positive=bytearray(center)
    struct.pack_into('<H',positive,4+2*slot,d+10)
    alt=VM(rom).run(bytes(positive))[0]
    assert [k for k,(a,b) in enumerate(zip(guide,alt,strict=True)) if a!=b]==[20+4*slot]
    outcome.append(dict(degree=d,candidate_keys=keys,inactive_tail_ignored=True,active_slot_observed=True,
                        fixture_bytes=len(fixture),fixture_sha256=sha(fixture)))
print(json.dumps(dict(release='NO_GO',scope='detached candidate enumeration, no turn policy or routing proved',outcome=outcome),indent=2,sort_keys=True))
