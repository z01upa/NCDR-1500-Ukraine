"""Static dependency receipt from an authorized local WinCE 2.12 SH4 original."""
import hashlib,json,sys
from pathlib import Path

if not __debug__:raise RuntimeError('assertions required')
src=Path(sys.argv[1]).read_text()
old="assert n==5 and subsys==9 and major==2 and minor==12"
if src.count(old)!=1:raise ValueError('unsupported stock reader revision')
ns={'__name__':'closure_reader'}
exec(compile(src.replace(old,'assert n and subsys==9 and major==2 and minor==12'),'<checked-repo-reader>','exec'),ns)

class Sink:
    def mkdir(self,**kw):pass
    def __truediv__(self,key):return self
    def write_bytes(self,data):pass
    def write_text(self,data):pass

im=ns['Image'](Path(sys.argv[2]))
sha=hashlib.sha256(im.b).hexdigest()
assert sha=='ed2f3546e83130e03e8e8ef713540417e56e4dd7eebd313cba1065408e4d7906'
rom,=[r for r in im.meta['rom_candidates'] if r['all_names_readable']]
idx={m['name'].lower():m for m in rom['modules']}
q='nk.exe filesys.exe coredll.dll device.exe navimain.exe fact.dll metainfo.dll navidb.dll navigationrem.dll rm_handler.dll nmicore_ce.dll navigationproxystub.dll rm_handlerproxystub.dll atapi.dll cdfs.dll'.split()
seen={}
while q:
    name=q.pop(0)
    if name in seen:continue
    r=seen[name]=ns['recover'](im,idx[name],Sink())
    if ((r['directories'][0]['rva'] and 'exports_error' in r)
       or (r['directories'][1]['rva'] and 'imports_error' in r)):
        raise ValueError('stock table parsing failed')
    q.extend(x['name'].lower() for x in r['imports'])
matched=missing=0
for r in seen.values():
    for dep in r['imports']:
        dst=seen[dep['name'].lower()]
        keys={e[k] for e in dst['exports'] for k in ('name','ordinal') if e[k] is not None and e['rva']}
        for s in dep['symbols']:
            if s.get('name',s.get('ordinal')) in keys:matched+=1
            else:missing+=1
assert (len(seen),matched,missing)==(29,2923,0)
print(json.dumps(dict(scope='STATIC_STOCK_IMPORT_EXPORT_MATCH_ONLY',input_sha256=sha,
      modules=len(seen),matched=matched,missing=missing,release='NO_GO'),sort_keys=True,indent=2))
