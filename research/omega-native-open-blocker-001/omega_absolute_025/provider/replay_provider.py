"""Actual CLI replay: authorized inputs stay private. Emits hashes and counts, no data."""
import argparse, hashlib, json, os, shutil, subprocess, sys, tempfile
from pathlib import Path
from offline_provider import SCHEMA, CHUNK

HERE = Path(__file__).resolve().parent
TREE = Path('research/omega-native-open-blocker-001')
PLAN = '547528c95e64c20dfa476c67885ebeb052ff5c127974854b9d1712dbf58a18e3'
P21 = '43746e652b163385cd2adf4bfd7abd31f11ec1df55b886b635a8bc279b3008a5'
C21 = '1db1faa8ed04887000f849e227bad3be655a787df02a2c37801918506171fe10'
EUZ = '73446b326e83b96c4886a4d4406d24135705876616918e9768ae02aa53769e6e'
ISO = '0f56bef3998e31d51461ad58baf7f259e242fb40dbbf4c17c8616122b21341dd'
def need(ok, msg):
    if not ok: raise ValueError(msg)
def sha(path):
    with path.open('rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()
def wire(data):
    return (json.dumps(data,sort_keys=True,indent=2)+'\n').encode()
def member(key,path,size,digest):
    return {'key':key,'path':path,'size':size,'sha256':digest}
def root_manifest(edition,kind,files):
    return {'schema':SCHEMA,'edition':edition,'kind':kind,'files':files}
def cli(root, body, fail=False):
    m=root/'edition.json';m.write_bytes(wire(body))
    args=[sys.executable,'-B',str(HERE/'offline_provider.py'),'verify',str(root),str(m),'--pin',sha(m)]
    proc=subprocess.run(args,capture_output=True,text=True)
    need(proc.returncode==(2 if fail else 0),'unexpected CLI exit '+str(proc.returncode)+': '+proc.stderr)
    if fail:
        need('mismatch' in proc.stderr,'incorrect rejection cause')
        return True
    return json.loads(proc.stdout)
def authored(base,tmp):
    lane=base/TREE/'omega_absolute_021/road'
    need(sha(lane/'scale_021.py')==C21 and sha(lane/'ROAD-SCALE-021.json')==P21,'O21 source/receipt drift')
    sys.path.insert(0,str(lane))
    from scale_021 import build
    cases = {c['profile']:c for c in json.loads((lane/'ROAD-SCALE-021.json').read_bytes())['held']}
    results=[]; raws={}; specs={}
    for layout in ('A','B'):
        name='terrace-12-'+layout
        blob,_,_=build(base,12,layout,'terrace')
        raws[layout]=blob
        r=cases[name];need(len(blob)==r['mp0_bytes'] and hashlib.sha256(blob).hexdigest()==r['blob_sha256'],'O21 generated map mismatch')
        specs[layout]=root_manifest('LAB-'+name,'authored-lab',[member('MP0','LAB.MP0',r['mp0_bytes'],r['blob_sha256'])])
        (tmp/'LAB.MP0').write_bytes(blob);results.append(cli(tmp,specs[layout]))
    return {'editions':results,'cross_edition_rejected':cli(tmp,specs['A'],True)}
def original(base, iso, tmp):
    plan = base/TREE/'omega_absolute_017/provider/PROVIDER-SOURCE-PLAN-017.json'
    need(sha(plan)==PLAN,'plan drift')
    meta=json.loads(plan.read_bytes())['media']; need(iso.stat().st_size==meta['iso_bytes'] and sha(iso)==meta['iso_sha256']==ISO,'wrong original')
    rows=meta['physical_db_members']; need(len(rows)==23 and sum(x['bytes'] for x in rows.values())==263696013,'incorrect source')
    with iso.open('rb') as f:
        for k,v in sorted(rows.items()):
            start=v['start_lba']*2048; left=v['bytes']
            need(0<=start<=meta['iso_bytes']-left,'bad physical source extent')
            f.seek(start)
            with (tmp/k).open('xb') as out:
                while left:
                    b=f.read(min(left,CHUNK))
                    need(b,'short source')
                    out.write(b);left-=len(b)
    body=root_manifest('BENELUX-CD7184-DB','licensed-original-offline',[member(k,k,v['bytes'],v['sha256']) for k,v in sorted(rows.items())])
    check=cli(tmp,body)
    need(check['count']==23 and check['bytes']==263696013,'wrong verified set')
    return {'medium_sha256':ISO,'extent_plan_sha256':PLAN,'audit':check}
def swiss(base,tmp):
    import zipfile
    for path,pin in [('EUZ.z01','746e63765f9b16132a49c250e32a8b0d7f59b11a30b570ac699eb6a02433c03a'),('EUZ.zip','81c8614b554f1bd140d81e0d10f1da2d5d27c271348775126e95846f57a61c24')]:
        need(sha(base/path)==pin,'original split input mismatch')
    with tempfile.TemporaryDirectory(dir=tmp) as z:
        merged=Path(z)/'merged.zip'
        subprocess.run(['zip','-q','-s','0',str(base/'EUZ.zip'),'--out',str(merged)],check=True)
        with zipfile.ZipFile(merged) as archive:
            need(archive.namelist()==['EUZ.MP0'],'wrong archive')
            with archive.open('EUZ.MP0') as f,(tmp/'EUZ.MP0').open('xb') as g:shutil.copyfileobj(f,g,CHUNK)
    return cli(tmp,root_manifest('SW-EUZ-RESOURCE','licensed-original-offline',[member('MP0','EUZ.MP0',30281958,EUZ)]))
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--base',required=True,type=Path);p.add_argument('--iso',type=Path)
    p.add_argument('--swiss',action='store_true');p.add_argument('--private-temp',required=True,type=Path)
    a=p.parse_args();base=a.base.resolve()
    with tempfile.TemporaryDirectory(dir=a.private_temp) as d:
        tmp=Path(d)
        out={'schema':'ncdr.025.provider-demo/1','scope':'OFFLINE_ONLY','authored':authored(base,tmp)}
        if a.iso:out['benelux']=original(base,a.iso,tmp)
        if a.swiss:out['switzerland']=swiss(base,tmp)
        print(wire(out).decode(),end='')
if __name__=='__main__':main()
