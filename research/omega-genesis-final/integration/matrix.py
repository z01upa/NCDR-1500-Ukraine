"""Read-only comparison. No media generation, mount, or OEM outputs."""
import argparse,hashlib,json,re,sys
from pathlib import Path
from compare import candidate,KEYS,CANDIDATE,pin

def key(path):
    s=path.rsplit('/',1)[-1].upper()
    if s=='ZONE.CFG':return s
    ext=s.rsplit('.',1)[-1] if '.' in s else ''
    return ext if ext in KEYS else None

def classify(nodes):
    main={k:[] for k in KEYS}
    aux={}
    non_db=0
    for path,r in nodes.items():
        k=key(path)
        if k and path.startswith('/DB/'):
            main[k].append(r)
        elif path.startswith('/DB/'):
            ext=path.rsplit('/',1)[-1].rsplit('.',1)[-1]
            label=ext.upper() if re.fullmatch(r'[a-zA-Z0-9]{1,6}',ext) else '<other>'
            aux[label]=aux.get(label,0)+1
        else:non_db+=1
    return main,aux,non_db

def ingest(row,base):
    from genesis_media import inventory
    def path(k):
        p=base/row[k]
        if not p.resolve().is_relative_to(base.resolve()):raise ValueError('input path escape')
        return p
    iso=path('iso'); stock=path('extracted')
    pin(iso,row['sha256'])
    try:
        d=inventory(iso,allow_unversioned=True)
    except ValueError as exc:
        if row['id']!='CD_7190' or row['sha256']!='f9c7252d1aecb3d8933373d0dd181b3571269540852803cf0d0507509a33ba3d' or not str(exc).startswith('extents overlap:'):raise
        reported=str(exc).split(':',1)[0]
        d=None
    pin(iso,row['sha256'])
    n={p:r for p,r in d['nodes'].items() if r['kind']=='file'} if d is not None else {}
    if not stock.is_dir() or stock.is_symlink():raise ValueError('extraction missing')
    e={}
    for p in stock.rglob('*'):
        if p.is_symlink():raise ValueError('nonordinary extracted entry')
        if p.is_file():
            with p.open('rb') as f:
                e['/'+p.relative_to(stock).as_posix()]=(p.stat().st_size,hashlib.file_digest(f,'sha256').hexdigest())
        elif not p.is_dir():raise ValueError('nonordinary extracted entry')
    if d is None:
        listed={}
        for line in (base/'root'/f"{row['id']}.tsv").read_text().splitlines():
            p,n,h=line.split(chr(9))
            if '/'+p in listed:raise ValueError('duplicate extraction manifest path')
            listed['/'+p]=(int(n),h)
        if listed!=e:
            raise ValueError('7190 extraction differs or contains map resources')
        return dict(id=row['id'],provenance='IMAGE_PIN_AND_EXTRACTION_MANIFEST_ONLY_PRIMARY_REJECTED',
                    primary_rejection=reported,sha256=row['sha256'],files_eq=None,
                    extracted_files_verified=len(e),extracted_db_resource_matches={k:sum(p.startswith('/DB/') and key(p)==k for p in e) for k in KEYS},db_resource_matches=dict.fromkeys(KEYS,0),
                    primary_bytes=dict.fromkeys(KEYS,0),non_db_installer_or_other=sum(not p.startswith('/DB/') for p in e),mixed_map_and_update=True)
    if e!={p:(r['size'],r['sha256']) for p,r in n.items()}:
        raise ValueError('image vs independent extraction differ')
    main,aux,non_db=classify(n)
    return dict(id=row['id'],provenance='ORIGINAL_IMAGE_PRIMARY_AND_EXTRACT_CROSSCHECKED',
                sha256=row['sha256'],files_eq=len(e),
                db_resource_matches={k:len(v) for k,v in main.items()},
                primary_bytes={k:sum(r['size'] for r in v) for k,v in main.items()},
                db_aux_by_extension=aux,non_db_installer_or_other=non_db,
                physically_working_at_test=False)

def assemble(head,folder,basedir,manifest):
    if not re.fullmatch('[a-f0-9]{40}',head):raise ValueError('bad baseline commit')
    city=candidate(folder)
    rows=json.loads(manifest.read_bytes())
    tested_writers=set(('MP0','CTY','ZONE.CFG','CT','CL','RT','RL','RD','FEA','PDX'))
    readers=set(KEYS)
    ids=set()
    if not isinstance(rows,list):raise ValueError('manifest must be a list')
    discs=[]
    for row in sorted(rows,key=lambda r:r['id']):
        if not re.fullmatch(r'CD_[0-9]{4}',row['id']) or row['id'] in ids:raise ValueError('bad reference id')
        ids.add(row['id']); discs.append(ingest(row,basedir))
    resource={}
    for k,c in city.items():
        n=sum(d['db_resource_matches'][k]>0 for d in discs)
        extracted_n=sum(d.get('extracted_db_resource_matches',{}).get(k,0)>0 for d in discs)
        resource[k]=dict(checked_original_isos_with_file=n,extraction_only_samples=extracted_n,candidate=c,
            gates=dict(original_sample_obtained='PASS_FILE_PRESENT' if n or extracted_n else 'NOT_SEEN_IN_CHECKED_ISOS',
                       structure_documented='PARTIAL',
                       reader_implemented='PARTIAL_OR_OFFLINE' if k in readers else 'UNCONFIRMED',
                       writer_implemented='PARTIAL_LAB_ONLY' if k in tested_writers else 'NO_FULL_WRITER_PROVEN',
                       validator_implemented='PARTIAL_OR_OFFLINE',
                       reproducible_build_confirmed='PASS_DETACHED_LAB_ONLY' if c['present'] else 'NOT_STAGED_947b',
                       cross_resource_compatibility_confirmed='UNCONFIRMED_NATIVE',
                       native_acceptance_confirmed='NO'))
    return dict(checkout=head,mp0_sha256=CANDIDATE,expected_reference_discs=9,
                release_blockers=['complete native resource set', 'stock runtime and DBVersion', 'exact address/position/route', 'transport, CID and guidance', 'physical media compatibility'],
                verified_iso_and_extraction_pairs=sum(d['files_eq'] is not None for d in discs),reference_scope='PRIMARY_ISO_OR_EXPLICIT_EXTRACTION_ONLY',
                original_images=discs,resources=resource,release='NO_GO',
                native_city_resources_accepted=0,experimental_image_built=False)
def main():
    a=argparse.ArgumentParser()
    for k,t in [('head',str),('candidate',Path),('base',Path),('manifest',Path)]:a.add_argument(k,type=t)
    z=a.parse_args()
    print(json.dumps(assemble(z.head,z.candidate,z.base,z.manifest),sort_keys=True,indent=2))
if __name__=='__main__':
    try:main()
    except (ValueError,OSError,TypeError,KeyError) as e:print('BLOCKED:',e,file=sys.stderr);sys.exit(2)
