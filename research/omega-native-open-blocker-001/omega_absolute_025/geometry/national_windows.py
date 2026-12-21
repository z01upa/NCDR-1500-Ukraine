"""Produce ONE pinned PBF extract for the 4 lab windows. No nationwide SQL.
Exact attribution: © OpenStreetMap contributors, ODbL 1.0; provider Geofabrik.
Run with O23 road/osm_index_023.py on PYTHONPATH and pyosmium installed.
All source artefacts and member records remain private; publish aggregate receipts only.
"""
import argparse,hashlib,json,os,shutil,sqlite3,subprocess,time
from pathlib import Path
from contextlib import closing
import osm_index_023
from neutral_geometry_025 import ro,PROFILES,js
PIN='e08b4a8f88711aea8d8c9fa89b4eb161708c79a9290e30a6aee5cf748853a881'
SIZE=888141800
WORLD={'node':113254326,'way':14385717,'relation':350420}
# One superset disjoint mask. Widen first polygon to the historic comparator's bbox.
SOURCE_MASK=[(360300000,498800000,364700000,501200000),PROFILES['dnipro'][0],PROFILES['kryvyi-rih'][0]]
def sha(path):
    with Path(path).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def run(source,work,osmium):
    source=Path(source);work=Path(work)
    if source.stat().st_size!=SIZE or sha(source)!=PIN:raise ValueError('refuse substitute national source')
    if shutil.disk_usage(work.parent).free<2*1024**3:raise OSError('insufficient regional scratch budget')
    work.mkdir(exist_ok=False);clock=time.monotonic()
    polygons=[]
    for x,y,z,t in SOURCE_MASK:
        polygons.append([[[v/1e7,w/1e7] for (v,w) in ((x,y),(z,y),(z,t),(x,t),(x,y))]])
    polygons={'type':'FeatureCollection','features':[{'type':'Feature','properties':{},'geometry':{'type':'MultiPolygon','coordinates':polygons}}]}
    mask=work/'source-mask.geojson';mask.write_text(js(polygons)+'\n')
    pbf=work/'windows.osm.pbf'
    env={**os.environ,'OSMIUM_POOL_THREADS':'2'}
    subprocess.run([osmium,'extract','--no-progress','-s','smart','-S','types=restriction','-p',str(mask),'-o',str(pbf),str(source)],check=True,env=env)
    dt=time.monotonic()-clock; psha=sha(pbf)
    clock=time.monotonic()
    index=work/'windows.sqlite';receipt=osm_index_023.build_index(pbf,index,format='pbf',expected_sha256=psha)
    ix_seconds=time.monotonic()-clock
    # Ask the national source, not the local excerpt, which exact IDs were present outside.
    char={'node':'n','way':'w','relation':'r'}
    with closing(ro(index)) as db:
        missing={char[k]+str(i):n for k,i,n in db.execute('SELECT target_kind,target_id,count(*) FROM missing_references GROUP BY 1,2')}
    found=set()
    if missing:
        idfile=work/'missing.private.ids';idfile.write_text(''.join(i+'\n' for i in sorted(missing)))
        proc=subprocess.Popen([osmium,'getid','-i',str(idfile),'-f','opl',str(source)],env=env,stdout=subprocess.PIPE)
        with proc.stdout:
            for line in proc.stdout:
                token=line.split(b' ',1)[0].strip().decode()
                if token not in missing or token in found:raise ValueError('wrong id in national presence check')
                found.add(token)
        # osmium getid exits 1 for requested IDs not present. Verify count with fileinfo below for source validity.
        result=proc.wait()
        if result!=0 and not (result==1 and len(found)<len(missing)):raise RuntimeError('national lookup failed')
    # Independent full streaming national count, incl. header date; never materializes national coordinates/index.
    national=json.loads(subprocess.check_output([osmium,'fileinfo','-e','-j',str(source)],env=env))
    counts={k:national['data']['count'][k+'s'] for k in WORLD}
    date=national['header']['option'].get('osmosis_replication_timestamp')
    if counts!=WORLD or date!='2026-12-19T21:20:56Z':raise ValueError(f'wrong source date/counts: {date} {counts}')
    summary={'schema':'omega025-country-windows/v1','national_sha256':PIN,'national_bytes':SIZE,'national_counts':counts,'snapshot_utc':date,'provider':'Geofabrik, https://download.geofabrik.de/europe/ukraine-261219.osm.pbf','attribution':'© OpenStreetMap contributors; https://www.openstreetmap.org/copyright ; Open Database License 1.0','strategy':'osmium smart types=restriction; all in-mask nodes and incident complete ways, touching relations incl parents. No guarantee for through-ways lacking in-window vertex; arbitrary relation descendants not guaranteed.','source_mask_e7':SOURCE_MASK,'index':receipt,'extract_seconds':round(dt,3),'index_seconds':round(ix_seconds,3),'index_bytes':index.stat().st_size,'omissions':{'unique_targets_omitted_locally_present_nationally':len(found),'ref_occurrences_omitted_locally_present_nationally':sum(missing[x] for x in found),'unique_targets_missing_from_pinned_national':len(missing)-len(found),'ref_occurrences_missing_from_pinned_national':sum(missing.values())-sum(missing[x] for x in found),'missing_target_state_sha256':hashlib.sha256(js(sorted((x,'PRESENT_NATIONALLY' if x in found else 'MISSING_NATIONALLY') for x in missing)).encode()).hexdigest()},'real_mp0':False,'driving':False}
    (work/'source-completeness.json').write_text(js(summary)+'\n');return summary
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('source');p.add_argument('work');p.add_argument('--osmium',default='osmium');print(js(run(**vars(p.parse_args()))))
