"""Isolated native external-edge query comparison with unmodified file-backed input."""
import sys,json,hashlib,struct
from pathlib import Path
from ncdr_mac.native_container import parts,inflate
from tools.NCDR224_INDEPENDENT_VERIFIER import read
from tools.NCDR225_OEM_DIFFERENTIAL_ORACLE import one

def sha(b):return hashlib.sha256(b).hexdigest()

rom,mp0=(Path(p).read_bytes() for p in sys.argv[1:])
assert sha(rom)=='91d33ac02d82dc109e65d83c87e44a00cba02887fb14e6e5b136eb16db0a35a9'
assert sha(mp0)=='73446b326e83b96c4886a4d4406d24135705876616918e9768ae02aa53769e6e'
_,rows,_,streams=parts(mp0)
def capture(parcel,eid):
    g=read(inflate(streams[parcel],rows[parcel][-2]))
    edge=g['edges'][eid]
    side=next(i for i,(flag,key) in enumerate(edge['ends']) if not flag)
    far=g['secondary'][edge['ends'][1-side][1]]
    raw=g['sections'][5][eid*14:(eid+1)*14]
    x=one(rom,g,raw,side,current_node=edge['ends'][side][1])
    full=bytes.fromhex(x['output'])
    query=full[64:80]
    kind,X,Y,tag=struct.unpack('<iiiI',query)
    assert kind==-2 and (X,Y)==far
    return full,query,tag
cases=json.loads(Path('cases.json').read_bytes())
assert len(cases)==4
runs=[capture(c['source_parcel'],c['source_s5']) for c in cases]
control=capture(107,119)
blocks=[]
for pos in (0,2):
    a,b=cases[pos:pos+2]
    x,y=runs[pos:pos+2]
    assert a['source_parcel']==b['source_parcel'] and a['matching_head']!=b['matching_head']
    blocks.append(dict(source_parcel=a['source_parcel'],contrasting_source_s5=[a['source_s5'],b['source_s5']],
      static_targets=[a['matching_head'],b['matching_head']], exact_same_oem_marker_xy_tag=x[1]==y[1],
      same_complete_helper_output=x[0]==y[0],
      different_byte_offsets_outside_query=[i for i,(m,n) in enumerate(zip(x[0],y[0])) if m!=n and not 64<=i<80],
      both_different_from_distinct_stock_control=x[1]!=control[1] and y[1]!=control[1],
      tag_words_equal=x[2]==y[2]))
assert all(b['both_different_from_distinct_stock_control'] for b in blocks)
print(json.dumps(dict(rom_sha256=sha(rom),stock_sha256=sha(mp0),
  input_payload='authentic unmodified S5 records and local head ordinals',
  result_scope='OEM helper output only; scratch marker, XY, and tag bytes 64..79; not a route or provider claim',
  contrasts=blocks,release='NO_GO'),indent=2))
