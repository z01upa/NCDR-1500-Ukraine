"""Decode only the pinned OEM FDF init key and its own value records."""
import hashlib,json,re,struct,sys
from pathlib import Path

def run(b):
    if hashlib.sha256(b).hexdigest()!='d297d85d21ef7e3fd540416b46ee3bbebec099f6ac1fc58ef276d61186782490':
        raise ValueError('wrong FDF revision')
    def record(p):
        n,kind,typ,units,payload=struct.unpack_from('<5H',b,p)
        end=p+4+n
        cut=p+10+2*units
        if end!=cut+payload or end>len(b): raise ValueError('record extent')
        name=b[p+10:cut].decode('utf-16le')
        if not name.endswith('\0'): raise ValueError('unterminated name')
        return end,kind,typ,name[:-1],b[cut:end]
    p,kind,root,key,body=record(0x6a279)
    if (kind,root,key,body)!=(1,2,'init',b''): raise ValueError('wrong init record')
    launches,depends={},{}
    while True:
        p,kind,typ,name,body=record(p)
        if kind==1: break
        match=re.fullmatch(r'(Launch|Depend)([0-9]+)',name)
        if kind!=2 or not match: raise ValueError('unexpected init value')
        n=int(match[2])
        if match[1]=='Launch' and typ==1:
            s=body.decode('utf-16le')
            if not s.endswith('\0') or n in launches: raise ValueError('bad launch')
            launches[n]=s[:-1]
        elif match[1]=='Depend' and typ==3:
            if n in depends: raise ValueError('duplicate dependency')
            depends[n]=[i for i, in struct.iter_unpack('<H',body)]
        else: raise ValueError('unexpected value type')
    return dict(init=[dict(id=k,program=v,requires=depends.get(k,[]))
                      for k,v in sorted(launches.items())], scope='default_fdf_static_not_live_registry')

if __name__=='__main__':
    print(json.dumps(run(Path(sys.argv[1]).read_bytes()),sort_keys=True))
