"""Reproduce two fully bound dated editions; input files local and authorized, outputs private."""
import argparse,hashlib,json,subprocess,sys
from pathlib import Path
from qualify_cohort_027 import run as qualify
S=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(S/'navigation'))
def h(p):
    with Path(p).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def cli(p,args,out):
    with out.open('xb') as f:subprocess.run([sys.executable,'-B',str(p),*map(str,args)],check=True,stdout=f)
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for k in ['repo','geometry','output']:p.add_argument(k,type=Path)
    for l in 'ab':
        for k in ['mp0','s7','civic']:p.add_argument('--'+k+'-'+l,type=Path,required=True)
    a=p.parse_args();o=a.repo/'research/omega-native-open-blocker-001/omega_absolute_026';d=a.output
    if not d.name.endswith('.NON_DRIVABLE'):raise ValueError('private non-drivable work directory required')
    d.mkdir(exist_ok=False);cells=d/'cells.NON_DRIVABLE';view=d/'VIEW.idx';vr=d/'view.json';state=d/'cas';policy=d/'policy.json';ledger=d/'ledger.jsonl'
    cli(o/'navigation/road_strokes.py',['build',a.geometry,cells],d/'cells.json')
    cli(S/'navigation/view_027.py',['index',a.repo,cells,view],vr)
    cli(S/'navigation/physical_graphics_join.py',[a.repo,cells,a.mp0_a,a.mp0_b,d/'lookup.sqlite'],d/'join.json')
    cli(o/'completion/navigation/joint_rules_026.py',[a.repo,a.geometry,'--private-ledger',ledger,'--private-store',state],policy)
    for l in 'ab':
        mp,c,s=[getattr(a,k+'_'+l) for k in ('mp0','civic','s7')]
        rep=d/('replicas-'+l+'.NON_DRIVABLE')
        for verb in ('build','verify'):
            cli(S/'mp0/replica_fields_027.py',[verb,a.repo,a.geometry,mp,rep],d/(verb+'-replicas-'+l+'.json'))
        x={'mp0':str(mp),'civic':str(c),'s7':str(s),'view_receipt':str(vr),'view_index':str(view),'cells':str(cells/'TYPE20.NON_DRIVABLE.labparts'),
           'expected':{'mp0':h(mp/'BUILD.json'),'civic':h(c/'MANIFEST.json'),'s7':h(s/'S7-EDITION.json'),'view':h(vr)},
           'replica':{'replica_dir':str(rep),'expected_build_pin':h(rep/'BUILD.json')},'policy':{'policy_receipt':str(policy),'expected_policy_receipt_pin':h(policy),'content_dir':str(state),'ledger':str(ledger)}}
        (d/(l+'-source.json')).write_text(json.dumps(x))
        receipt=qualify(a.repo,d/('cohort-'+l+'.NON_DRIVABLE'),x);(d/(l+'-receipt.json')).write_text(json.dumps(receipt,indent=2)+'\n')
        print(json.dumps({'profile':receipt['profile'],'layout':receipt['layout'],'pin':receipt['edition_pin'],'source_geometry_db':receipt['geometry_sha256'],'bytes_per_pass':receipt['bytes_per_pass'],'release':False},sort_keys=True))
if __name__=='__main__':main()
