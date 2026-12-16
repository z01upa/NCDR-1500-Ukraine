"""Create a cross-disc catalog from independently produced ISO and unpack receipts."""
from pathlib import Path
import collections,hashlib,json,sys
ROOT=Path(sys.argv[1])
REQUIRED=('MP0','RD','CTY','CT','CL','RT','RL','IOF','IL','FEA','PDX','ZONE.CFG')
def key(name):
    p=Path(name)
    return 'ZONE.CFG' if p.name.upper()=='ZONE.CFG' else p.suffix[1:].upper()
def need(x,msg):
    if not x:raise ValueError(msg)
def report(include_files):
    ds=[]
    for lab in range(7178,7191):
        i=f'CD_{lab}'; ima=ROOT/'images'/f'{i}.iso'; trace=ROOT/'root'/f'{i}.tsv'
        if not trace.is_file():continue
        with ima.open('rb') as f: digest=hashlib.file_digest(f,'sha256').hexdigest()
        need(digest==(ROOT/'root'/f'{i}.sha').read_text().split()[0],'image hash changed')
        archive=ROOT/'root'/f'{i}.archive.json'
        ar=json.loads(archive.read_text()) if archive.is_file() else None
        if ar:need(ar['sha256']==digest and ar['image_bytes']==ima.stat().st_size,'reconstruction digest mismatch')
        files=[]
        for line in trace.read_text().splitlines():
            name,n,h=line.split('\t')
            files.append({'path':name,'bytes':int(n),'sha256':h})
        need(len({x['path'].casefold() for x in files})==len(files),'ambiguous paths')
        r=collections.Counter(key(x['path']) for x in files if x['path'].upper().startswith('DB/'))
        roles={t:r[t] for t in REQUIRED}
        out=dict(disc=i,bytes=ima.stat().st_size,sha256=digest,files_count=len(files),
                 roots=sorted({x['path'].partition('/')[0] for x in files if '/' in x['path']}),
                 nav_resources_in_DB=roles,reference_class=('UPDATE_MEDIA_NOT_REGIONAL_BASELINE' if lab==7190 else 'REGIONAL_MAP' if all(roles.values()) else 'NOT_A_COMPLETE_REGIONAL_MAP'),
                 provenance='reconstructed_7z' if ar else 'provided_iso',
                 archive_parts=len(ar['parts']) if ar else 0,native_mount_tested=False)
        if include_files:
            out['inventory']=files
            if ar:out['archive']=ar
        ds.append(out)
    need({x['disc'] for x in ds}=={f'CD_{i}' for i in (7178,7182,7183,7184,7185,7186,7187,7188,7190)},'not all nine receipts')
    return dict(status='NO_GO',method='Byte-level SHA-256 and checked filesystem reading; no OEM file contents emitted',discs=ds)
print(json.dumps(report('--full' in sys.argv),ensure_ascii=False,sort_keys=True,indent=2))
