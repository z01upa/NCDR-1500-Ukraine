"""Header-sized FEA and auxiliary-file inventory; never emits stock bytes."""
from pathlib import Path
import json,sys
from struct import unpack_from
out={}
for base in sorted(Path(sys.argv[1]).glob("CD_*")):
    a=list(base.glob('DB/*.FEA'))
    if len(a)!=1:raise ValueError('unexpected FEA multiplicity')
    with a[0].open('rb') as f:d=f.read(404)
    if unpack_from('>I',d,88)[0]!=4:raise ValueError('different FEA header profile')
    out[base.name]=dict(levels=[unpack_from('>8i',d,100+76*i)[4:] for i in range(4)],
        aux={k:len(list(base.glob('DB/*.'+k))) for k in ('MG1','MG2','MG3','PTI','PTP')},
        voice_dat=len(list(base.glob('VOICE/*.DAT'))))
print(json.dumps(dict(scope='EXTRACTED_STOCK_HEADER_GEOMETRY_NOT_CID',level_fields=['dx','dy','nx','ny'],discs=out),indent=2))
