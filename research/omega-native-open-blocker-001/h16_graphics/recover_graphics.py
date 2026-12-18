"""Read the authentic CE graphics modules from a pinned addressed ROM."""
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys

def run(decoded, extractor, output):
    def sha(data): return hashlib.sha256(data).hexdigest()
    if sha(extractor.read_bytes()) != '90f0d80ea6a2f686863de1e908ca66c0f44992645e00e99c90c489750ef7ce2b':
        raise ValueError('extractor revision')
    spec=importlib.util.spec_from_file_location('original_recovery',extractor)
    m=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    image=m.Image(decoded)
    if sha(image.b) != 'ed2f3546e83130e03e8e8ef713540417e56e4dd7eebd313cba1065408e4d7906':
        raise ValueError('wrong addressed ROM')
    c=next(r for r in image.meta['rom_candidates'] if r['romhdr_va']==0x8d2f66cc)
    if c['nummods']!=154 or image.read(c['signature_va'],8)!=b'ECEC'+struct.pack('<I',c['romhdr_va']):
        raise ValueError('wrong ROM directory')
    target={'ddraw.dll':(35,3,'DirectDrawCreate',0x1cb5458),
            'gdisub.dll':(39,3,'DDPolylineHQ',0x1c32fbc),
            'gwes.exe':(3,4,None,None),
            'ddstub.dll':(37,3,None,None),
            'ddcore.dll':(36,3,'DirectDrawCreate',0x1c75a78)}
    result={}
    # Reuse the pinned strict CE extractor with the sole generalization that
    # these known modules have 3 or 4 sections rather than 5.
    source=extractor.read_text()
    guard='assert n==5 and subsys==9 and major==2 and minor==12'
    if source.count(guard)!=1: raise ValueError('unknown section guard')
    ns={'__name__':'h16_extractor'}
    exec(compile(source.replace(guard,guard.replace('n==5','n in (3,4)')),str(extractor),'exec'),ns)
    for name,(index,count,symbol,address) in target.items():
        [item]=[r for r in c['modules'] if r['name'].lower()==name]
        if item['index']!=index or struct.unpack('<H',image.read(item['e32_va'],2))[0]!=count:
            raise ValueError('unexpected ROM directory entry')
        rec=ns['recover'](image,item,output/name)
        checks=[x['sha256'] for x in rec['sections'] if x['status']=='recovered']
        if len(checks)!=count: raise ValueError('incomplete stock module recovery')
        record={'toc_index':index,'section_sha256':checks}
        if symbol:
            [export]=[x for x in rec['exports'] if x['name']==symbol]
            if export['runtime_va']-0x2000000!=address or export['forwarder'] is not None:
                raise ValueError('native export does not match GFX bound import')
            record['export']={symbol:hex(address)}
        result[name]=record
    section=(output/'ddstub.dll'/'section_0.bin').read_bytes()
    def u(a):
        return struct.unpack_from('<I',section,a-0x1c61000)[0]
    assert section[0x1c:0x21]==b'DDRW\0'
    assert u(0x1c61254)==140 and u(0x1c61024+132*4)==0x1c62f48
    entry=u(0x1c62f68)
    if entry!=0x1c630dc: raise ValueError(f'unexpected server-side thunk {entry:x}')
    return dict(rom_modules=154,mapped=result,live_objects=False,
                ddrw=dict(slots=140,ordinal=132,server_adapter='0x1c62f48',client_table='0x1cbc258'))

if __name__=='__main__':
    print(json.dumps(run(*(Path(a) for a in sys.argv[1:])),sort_keys=True))
