"""Re-read pinned original explicit Delft list through isolated NavigationRem."""
from pathlib import Path
import hashlib,json,struct as s,sys
from il_heads import logical
from native_explicit import decode
def run(folder,rom,receipt):
    pin=json.loads(receipt.read_bytes())
    stock={ext:folder/('BNLZ.'+ext) for ext in ('IOF','IL')}
    for ext,p in stock.items():
        if hashlib.sha256(p.read_bytes()).hexdigest()!=pin['sha256'][ext]:raise ValueError('wrong input')
    iof,il=map(logical,stock.values())
    owner=pin['explicit']['rd_id']; target=pin['implicit']['rd_id']
    a=94+6*owner; entry=iof[a:a+6]; ptr,n=s.unpack('<IH',entry)
    ip,im=s.unpack_from('<IH',iof,94+6*target)
    if (ptr,n,ip,im)!=(9629560,24,0,32770):raise ValueError('wrong case')
    off=ptr; names={}
    for _ in range(n):
        key=s.unpack_from('<I',il,off)[0]
        e=il.index(0,off+11)
        names[str(key)]=il[off+11:e].decode('cp1252')
        off=e+1
    if off!=pin['explicit']['end']:raise ValueError('wrong list end')
    doc=dict(il_after94=il[94:off+57].hex(),explicit_iof={str(owner):entry.hex()},names=names)
    code=rom.read_bytes()
    trace,other=(decode(doc,code,f) for f in (0,165))
    if trace!=other or trace[0]['target']!=target or trace[0]['label']!='BAGIJN HOF':raise ValueError('native differential')
    # Negative control keeps bytes and query pinned but changes asserted identity.
    doc['names'][str(target)]='WRONG'
    try:decode(doc,code,0)
    except ValueError as e:
        if str(e)!='target/label mismatch':raise
    else:raise ValueError('incorrect identity control accepted')
    return dict(rom_sha256=hashlib.sha256(code).hexdigest(), input_sha256={k:pin['sha256'][k] for k in stock},
                scope='ISOLATED_ORIGINAL_SH4_EXPLICIT_LIST_CONSUMERS_HOST_FILE_SERVICES',
                owner=owner,len_trace=len(trace),first=trace[0],last_offset=trace[-1]['offset'],
                il_end=off,trace_sha256=hashlib.sha256(json.dumps(trace,sort_keys=True).encode()).hexdigest(),
                fill_controls=[0,165],wrong_name_rejected=True,implicit_expansion_executed=False,registered=False)
if __name__=='__main__':print(json.dumps(run(*map(Path,sys.argv[1:])),indent=2))
