"""Wire-to-source stroke multiset via the provider; not a diagnostic comparison of two screenshots."""
import json,sys
from pathlib import Path
from factory_028 import provider_mod,fea_stream,sh,check,scale,P
from regional_master_028 import conn
from contextlib import closing
from collections import Counter
def verify(base,geo,region,fea,out):
    v,reg=provider_mod(base);gp=sh(geo);fp=sh(fea);strokes=Counter();held=Counter()
    refs=json.loads((base/P/'omega_absolute_025/geometry/REGIONAL-BUILD-RECEIPTS.json').read_bytes())
    profile='multiregion-windows' if region=='union' else region
    check(any(v['sqlite_sha256']==gp for v in refs[profile]['runs']),'unqualified regional geometry')
    with closing(conn(geo)) as db:
        for ax,ay,bx,by in db.execute('select a.x,a.y,b.x,b.y from segments s join points a on a.id=s.a join points b on b.id=s.b'):
            x,y,X,Y=(scale(ax),scale(ay),scale(bx),scale(by))
            if (x,y)==(X,Y):held['source_E5_degenerate']+=1
            elif not (-32768<=X-x<=32767 and -32768<=Y-y<=32767):held['delta_outside_i16']+=1
            else:strokes[x,y,X,Y]+=1
    pin=reg.pack(base,out,profile,gp,'g',{'FEA':(fea,fea.stat().st_size,fp)})
    with reg.Bundle(base,out,pin) as b:r,_=fea_stream(base,v.Provider(b),{'FEA':fp},strokes,{},{})
    return dict(profile=profile,source_geometry_sha256=gp,actual_fea_sha256=fp,held=held,independent_actual_fea=r,provider_edition=pin,release=False)
if __name__=='__main__':
    base,geo,region,fea,out=sys.argv[1:];print(json.dumps(verify(Path(base),Path(geo),region,Path(fea),Path(out)),sort_keys=True))
