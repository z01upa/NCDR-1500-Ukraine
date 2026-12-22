"""Read actual rebuilt H26 A/B packs by O29; don't alter H26 or treat older successes as new format rules."""
import argparse,hashlib,json,subprocess,sys,time
from pathlib import Path
def sha(p):
    with open(p,'rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def run(repo,source,h26,work):
    repo,source,h26,work=map(Path,(repo,source,h26,work));st=repo/'research/omega-native-open-blocker-001/omega_absolute_029'
    baseline=json.loads((st/'master/H26-CONVERGENCE-029.json').read_bytes());summary={}
    for layout in 'ab':
        bundle=h26/'pass1.NON_DRIVABLE'/layout/'bundle.NON_DRIVABLE'
        pin=baseline['verified'][layout]['indexed']['edition']
        rec=work/('H26-'+layout+'.json');target=work/('H26-'+layout+'.NON_DRIVABLE')
        if sha(bundle/'OFFLINE-EDITION.json')!=pin:raise ValueError('unqualified H26 edition')
        if not target.exists():
            p=subprocess.run([sys.executable,'-B',str(st/'master/factory_029.py'),'converge-h26',str(repo),str(st),str(source),str(h26/'a.NON_DRIVABLE/qualified.sqlite'),str(bundle),pin,str(target)],capture_output=True,text=True)
            if p.returncode:raise ValueError(p.stderr[-900:])
            rec.write_text(p.stdout)
        got=json.loads(rec.read_bytes())
        for name,expected in baseline['actual_files_per_layout'][layout].items():
            if sha(target/name)!=expected:raise ValueError('replayed H26 actual byte mismatch: '+name)
        summary[layout]={'physical_bundle_sha256':sha(target/'snapshot.NON_DRIVABLE/DATA.PACK'),'source_locator_sha256':sha(target/'source-locator.NON_DRIVABLE.sqlite'),'complete_roles':got['complete_roles'],'counts':{k:got['indexed'][k] for k in ('physical_s5','source_occurrences','named_s7','roads','cross_parcel_source_pairs')},'logical_sha256':got['indexed']['logical_sha256'],'native':False,'scope':'re-executed baseline; actual source occurrences and physical same-edition A/B. Not newly generated OEM fields.'}
    assert summary['a']['logical_sha256']==summary['b']['logical_sha256']
    return summary
if __name__=='__main__':
    p=argparse.ArgumentParser();[p.add_argument(x) for x in ('repo','source','h26','work')];print(json.dumps(run(**vars(p.parse_args())),sort_keys=True,indent=2))
