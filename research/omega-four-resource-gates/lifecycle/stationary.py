"""Bind stationary original-control evidence to the actual reviewed ISO extent.
A pass means a reviewable receipt, never a physical compatibility attestation.
"""
import sys,json,hashlib
from pathlib import Path
from optical_paths import read_image
from lifecycle import audit,need,sha

ISO='0f56bef3998e31d51461ad58baf7f259e242fb40dbbf4c17c8616122b21341dd'
MP0='5ad008eb92031ca067cdbfae50b6d98d9865665247c64650f409f561c85bbd3a'
def contract(iso):
    d=read_image(iso)
    need(d['image_sha256']==ISO,'unsupported original image')
    p='/DB/BNLZ.MP0'
    r=d['nodes'][p]
    need(r['kind']=='file','expected native MP0')
    extent=2048*r['lba']; n=r['size']
    with iso.open('rb') as f:
        f.seek(extent); m=f.read(n)
        need(len(m)==n and hashlib.sha256(m).hexdigest()==MP0,'unproven MP0 extent')
        f.seek(0)
        need(hashlib.file_digest(f,'sha256').hexdigest()==ISO,'image changed')
    return dict(iso_sha256=ISO,mp0_sha256=MP0,mp0_path=p,mp0_offset=extent,mp0_size=n)
def check_receipt(info,doc,log,setup):
    need(log.stat().st_size>0 and setup.stat().st_size>0,'empty evidence source')
    need(doc['mp0_sha256']==info['mp0_sha256'],'MP0 hash not from the ISO')
    need(doc['setup_sha256']==sha(setup),'setup artifact not bound')
    need(doc['offset_unit']=='byte','offset units must be declared')
    size=log.stat().st_size
    need(all(type(e['offset']) is int and 0<=e['offset']<size for e in doc['events']),'event outside raw record')
    r=audit(doc,'original',info['iso_sha256'],sha(log))
    for k in (3,9):
        ver=doc['events'][k]
        v=ver['value']
        need(type(v) in (str,int) and (type(v) is int or v.strip()),'missing version value')
        need(type(ver['provider_status']) is int and ver['provider_status']==0,'provider version read failed')
    return r
if __name__=='__main__':
    args=list(map(Path,sys.argv[1:]))
    if len(args) not in (1,4):raise SystemExit('usage: stationary.py ISO [receipt.json raw.log setup.json]')
    try:
        c=contract(args[0])
        receipt=None
        if len(args)==4:receipt=check_receipt(c,json.loads(args[1].read_bytes()),*args[2:])
        print(json.dumps(dict(contract=c,receipt=receipt,native_accepted=False,status='NO_GO'),indent=2))
    except (ValueError,KeyError,TypeError,OSError) as e:
        raise SystemExit('incomplete or inconsistent: '+str(e))
