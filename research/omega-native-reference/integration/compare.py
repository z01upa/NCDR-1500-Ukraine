"""Read-only, conservative ISO inventory / detached-candidate comparison."""
import argparse,hashlib,json,re,os,stat,sys
from pathlib import Path
from optical_paths import read_image
KEYS=('MP0','RT','RD','CTY','CT','CL','RL','IOF','IL','FEA','PDX','ZONE.CFG')
CANDIDATE='947b2d1b1980a148ae22bebbc409b17eec6ec18dc5329720d171a8e58da2c3c2'
def need(x,m):
    if not x:raise ValueError(m)
def pin(f,d):
    fd=os.open(f,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as h:
        before=os.fstat(h.fileno())
        need(stat.S_ISREG(before.st_mode),'regular file required')
        got=hashlib.file_digest(h,'sha256').hexdigest()
        need(got==d and all(getattr(before,k)==getattr(os.fstat(h.fileno()),k) for k in ('st_size','st_mtime_ns','st_ctime_ns')),'digest mismatch or changed input')
def candidate(folder):
    full=(folder/'SINGLE_REVISION.json').is_file()
    m=json.loads((folder/('SINGLE_REVISION.json' if full else 'ACCEPTANCE.json')).read_bytes())
    need(m['mp0_sha256']==CANDIDATE and m['release']=='NO_GO' and m['mountable'] is False and
         m['native_accepted']==0 and set(m['resources'])==set(KEYS),'candidate revision/gate')
    approved={'MP0':'Map.NON_DRIVABLE.mp0lab','CTY':'CTY.lab','ZONE.CFG':'ZONE.CFG.disabled'}
    rows={}
    for k,r in m['resources'].items():
        need(r['native_accepted'] is False,'fabricated native acceptance')
        expected=approved.get(k)
        need(r.get('artifact')==expected,'unrecognized candidate artifact')
        if expected:
            p=folder/expected
            need(p.stat().st_size==r['bytes'],'wrong candidate size')
            pin(p,CANDIDATE if k=='MP0' else r['sha256'])
        rows[k]=dict(present=bool(expected),status=r['status'],bytes=r.get('bytes'),native_accepted=False)
    if not full:
        for name,digest in {'CTY.lab':'99719c98ab982b13aa3bb7ebf1d12a5edde04413828303e33cd22193c88eda07',
                      'ZONE.CFG.disabled':'31e2dcfb83aa6cb78c8d5ecbe008d5feb2a846312312aa2822796874d699f5e2'}.items():
            pin(folder/name,digest)
        return rows
    b=json.loads((folder/'BOUND.json').read_bytes())
    need(b['mp0_sha256']==CANDIDATE and b['release']=='NO_GO' and b['native'] is False and
        b['activation'] is False and b['DBVersion'] is None,'candidate binding')
    for k in ('CTY','ZONE.CFG'):need(b['resources'][k]==m['resources'][k]['sha256'],'candidate resources split')
    pin(folder/'TOPOLOGY.json',b['topology_sha256'])
    return rows
def compare(iso,iso_sha,checkout,folder,manifest):
    need(re.fullmatch('[0-9a-f]{40}',checkout),'commit identity expected')
    rows=candidate(folder)
    pin(iso,iso_sha)
    result=read_image(iso)
    pin(iso,iso_sha)
    lib={}
    for line in manifest.read_text().splitlines():
        name,n,h=line.split(chr(9))
        need(name not in lib,'duplicate libarchive path')
        lib[name]=(int(n),h)
    tree={path.lstrip('/').removesuffix(';1').removesuffix('.'):(r['size'],r['sha256'])
          for path,r in result['nodes'].items() if r['kind']=='file'}
    need(tree==lib,'ISO trees/inventory fail independent concordance')
    for k,r in rows.items():
        files=[]
        for path,node in result['nodes'].items():
            name=path.rsplit('/',1)[-1].split(';',1)[0].upper()
            if node['kind']=='file' and (name=='ZONE.CFG' if k=='ZONE.CFG' else name.endswith('.'+k)):
                files.append(node['size'])
        r.update(reference_filename_matches=len(files),reference_filename_match_bytes=sum(files))
    return dict(checkout=checkout,mp0_sha256=CANDIDATE,reference_iso_sha256=iso_sha,resources=rows,
                independent_file_digest_matches=len(tree),primary_path_topology=result['path_topology']['status'],release='NO_GO',
                native_accepted=0,readiness=dict(
                    original_optical_inventory='PRIMARY_TREE_ONLY',
                    full_city_native_resource_bundle='BLOCKED',
                    original_stock_device_acceptance='UNCONFIRMED',
                    candidate_optical_compatibility='UNCONFIRMED',
                    registration_and_dbversion='UNCONFIRMED',
                    exact_address_and_colocation='UNCONFIRMED',
                    routing_and_transport='UNCONFIRMED',
                    native_fea_cid_and_guidance='UNCONFIRMED',
                    stationary_device_acceptance='NOT_AUTHORIZED'),scope='FILENAME INVENTORY ONLY; no authentication, registration, or compatibility proof')
def main():
    a=argparse.ArgumentParser()
    for k,t in (('iso',Path),('iso_sha',str),('checkout',str),('candidate',Path)):a.add_argument(k,type=t)
    a.add_argument('manifest',type=Path)
    args=a.parse_args()
    print(json.dumps(compare(args.iso,args.iso_sha,args.checkout,args.candidate,args.manifest),indent=2,sort_keys=True))
if __name__=='__main__':
    try:main()
    except (OSError,ValueError,KeyError,TypeError) as e:print('BLOCKED:',e,file=sys.stderr);sys.exit(2)
