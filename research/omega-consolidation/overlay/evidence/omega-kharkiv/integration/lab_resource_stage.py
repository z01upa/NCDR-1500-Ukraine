"""Detached MAP FACTORY producer stage, never an optical install tree."""
import json
from pathlib import Path
import tempfile
from lab_confluence import CANDIDATE, REPORT, SUFFIX
from lab_metric import require
from lab_transport_obligations import load_pinned, digest
from lab_city_acceptance import NATIVE_RESOURCES
import zone_lab

SUFFIX_OUT='.RESOURCES_LAB_ONLY'
RECEIPT='LAB_RESOURCE_REVISION.json'
ARTIFACT='ZONE.CFG.disabled'

def from_args(a,inputs,canonical,write_new):
    base, out = a.city_base,a.out
    require(base and base.name.endswith(SUFFIX) and base.is_dir()
            and not base.is_symlink() and {p.name for p in base.iterdir()}=={CANDIDATE,REPORT},
            'expected pinned city pair')
    require(out.name.endswith(SUFFIX_OUT) and not out.is_symlink() and
            not out.resolve().is_relative_to(base.resolve()) and out.parent.is_dir() and not out.parent.is_symlink(),
            'required detached lab resource path')
    receipt=load_pinned(base/REPORT,a.confluence_receipt_sha256)
    payload=load_pinned(base/CANDIDATE,a.confluence_sha256)
    j=json.loads(receipt)
    require(j['inputs']==inputs and j['candidate_sha256']==digest(payload)
            and j['candidate_bytes']==len(payload) and j['release']=='NO_GO',
            'city input revision mismatch')
    def audit(folder):
        require(folder.is_dir() and not folder.is_symlink()
                and {p.name for p in folder.iterdir()}=={ARTIFACT,RECEIPT},
                'unexpected resources')
        artifact=folder/ARTIFACT
        manifest=folder/RECEIPT
        require(all(p.is_file() and not p.is_symlink() for p in (artifact,manifest)),
                'invalid resources')
        data=artifact.read_bytes()
        zone=zone_lab.bind(base/CANDIDATE)
        fields=zone_lab.parse(data)
        require(zone['source_sha256']==inputs['source_sha256'] and fields==dict(key='khk',mask=1),
                'unexpected zone profile')
        return dict(schema='ncdr-detached-lab-resource-stage-v1',release='NO_GO',
            mountable=False, ready_for_optical_media=False, **zone,
            resources={'ZONE.CFG':dict(location=ARTIFACT,sha256=digest(data),bytes=len(data),
                                      verified='OFFLINE_ONE_ROW_TOKENIZER_FORMAT')},
            unstaged_native_resources=[r for r in NATIVE_RESOURCES if r!='ZONE.CFG'],
            native_registration=False)
    if a.mode=='confluence-resource-verify':
        result=audit(out)
        require((out/RECEIPT).read_bytes()==canonical(result),'resource receipt mismatch')
        return result
    require(not out.exists(),'resource stage already exists')
    with tempfile.TemporaryDirectory(prefix='.map-factory-',dir=out.parent) as d:
        folder=Path(d)/'stage'
        folder.mkdir()
        zone_lab.write(base/CANDIDATE,folder/'ZONE.CFG')
        (folder/'ZONE.CFG').rename(folder/ARTIFACT)
        write_new(folder/RECEIPT,b'')
        result=audit(folder)
        (folder/RECEIPT).unlink()
        write_new(folder/RECEIPT,canonical(result))
        require(not out.exists(),'resource stage already exists')
        folder.rename(out)
    return result
