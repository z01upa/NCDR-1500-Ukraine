"""Compare semantic projections for three read-only original control editions."""
import hashlib,json,re,sys
from pathlib import Path
PINS={
'BNL': ['53490dda470aee10e7a2e0ad2dcea9262b63797a23f93d8c328a004f523aa5ca','f358dd0d4f46498eec3cafed331e861430273cfb1be906b67663f6a9421fb9de','056876442c530e9e0782cff2b2847f7b7b0bcdbdf14e056a4fe0b4d688fe1dab','5ad008eb92031ca067cdbfae50b6d98d9865665247c64650f409f561c85bbd3a'],
'CE': ['970fa30098aab7e23c9032c2acfa176712a8d62c708e69dabc3b6e1d4f5080f6','ee65d3aed977d35413ce2f52902736e74804251cfa0632ff6195cf24583e0b3d','1ac1c091bbdec03a7808a4df3761e7beb08ee2a75f37fa314059faa8da3897cc','a5ec5f9b24f1dc647bc199bd08d8d0ada75623a26ce367aeb406d718a4fe9736'],
'SC':['61d8b80cc80e934e1d29bfbb83a466ac15329adbdb2979c46b282777eefe0b08','30f129b52aa5566c36fd45216d45466a35638c3be084f8d4e5d402998ffb8e4b','b3d5af6cdb6f73e42ea706efcd3b36c96ec64a64c17b0af106be88985f04f0ac','d80baf4f2227bd06d87f8815370b14f01562aa8e3bf491aa6db99cd0bfb4c97a']}
def inspect(toc,zone,abc,mp):
    def label(data,key):
        [row]=re.findall(rb'^'+key+rb':[ \t]*([^\r\n]+)',data,re.M)
        return row.strip()
    area=label(toc,b'Area')
    expected=area+label(toc,b'Version').replace(b'.',b'',2)
    stem=zone.split(b'=',1)[0].strip()
    def projection(b,i):return b[i:i+16].split(b'\0')[0]
    if stem!=area.lower() or projection(abc,48)!=expected or projection(mp,48)!=expected:
        raise ValueError('edition or stem mismatch')
    return dict(area=area.decode(),edition_projection=expected.decode(),zone_stem=stem.decode(),
        same_field={str(i):abc[i:i+16]==mp[i:i+16] for i in (32,48,64)},
        same_projection={str(i):projection(abc,i)==projection(mp,i) for i in (32,48,64)})
def run(roots):
    items=[]
    for a,p in zip(PINS,roots,strict=True):
        paths=[p/'CDROM.TOC',p/'DB'/'ZONE.CFG',p/'DB'/f'{a}.ABC',p/'DB'/f'{a}Z.MP0']
        t=[]
        for f,d in zip(paths,PINS[a],strict=True):
            b=f.read_bytes()
            if hashlib.sha256(b).hexdigest()!=d:raise ValueError('wrong control resource')
            t.append(b if f.suffix.upper() in ('.TOC','.CFG') else b[:114])
        items.append(t)
    findings=[inspect(*v) for v in items]
    assert all(all(row['same_projection'].values()) for row in findings)
    bad=[]
    for i,k in enumerate(('toc','zone','abc','mp0')):
        altered=items[0].copy();altered[i]=items[1][i]
        try:inspect(*altered)
        except ValueError:bad.append(k)
        else:raise ValueError('mixed edition accepted')
    return dict(scope='read_only_semantic_projection_not_author_rule',originals=findings,mixed_rejected=bad)
if __name__=='__main__':print(json.dumps(run([Path(p) for p in sys.argv[1:]]),sort_keys=True))
