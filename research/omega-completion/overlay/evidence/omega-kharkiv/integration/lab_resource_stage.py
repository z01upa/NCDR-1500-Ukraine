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
MP='Map.NON_DRIVABLE_FIXTURE.mp0lab'
ADDR_MANIFEST='DETACHED_ADDRESS_PROVENANCE.json'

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
    resources={'MP0':MP,'ZONE.CFG':ARTIFACT}
    expected={MP:payload}
    extra=set()
    if a.address_lab is not None:
        import sys
        sys.path[:0]=[str(a.base/'evidence'/d) for d in
                      ('omega-kharkiv/address','omega-followup/resource-consistency')]
        from city_prefix import FILES,verify
        from ncdr_mac.zip1 import decode_bytes
        address=a.address_lab
        require(address.name.endswith('.DETACHED_ADDRESS_ONLY') and address.is_dir()
                and not address.is_symlink() and {p.name for p in address.iterdir()}=={'PARTIAL.json',*FILES.values()},
                'wrong detached address directory')
        raw=load_pinned(address/'PARTIAL.json',a.address_lab_sha256)
        ar=json.loads(raw)
        require(ar['exact_parent_mp0_sha256']==digest(payload)
                and ar['scope']=='DETACHED_HOST_READBACK_ONLY_NOT_BOUND_TO_PHYSICAL_S8'
                and ar['release']=='NO_GO' and ar['activation'] is False and ar['native_runtime'] is False
                and set(ar['resources'])==set(FILES),'address manifest not bound to this lab revision')
        resources.update(FILES)
        expected.update({f:load_pinned(address/f,ar['resources'][k]) for k,f in FILES.items()})
        expected[ADDR_MANIFEST]=raw
        extra.add(ADDR_MANIFEST)
    if a.fea_lab or a.pair_lab:
        import lab_completion as profile
        require(digest(payload)==profile.MP and inputs['source_sha256']==profile.OSM,'wrong city profile')
    if a.fea_lab:
        resources['FEA']='City.NON_DRIVABLE.fealab'
        expected[resources['FEA']]=load_pinned(a.fea_lab,profile.FEA)
    if a.pair_lab:
        raw_pair=load_pinned(a.pair_lab/'PAIR.json',a.pair_lab_sha256)
        pair=json.loads(raw_pair)
        require(digest(raw_pair)=='564a7cbcd04a5b9b8e984a40ca7cc74073b252aa8e8917d447af7fa02aeda0f5' and not a.pair_lab.is_symlink() and pair['release']=='NO_GO'
                and pair['mp0_sha256']==digest(payload) and pair['partial_sha256']==digest(raw)
                and pair['parent_resources']==ar['resources'] and set(pair['resources'])=={'RD','CTY'},
                'unbound RD/CTY pair')
        for k in ('RD','CTY'):
            resources[k]=k+'.lab'
            expected[resources[k]]=load_pinned(a.pair_lab/resources[k],pair['resources'][k])
        extra.add('PAIR.json')
        expected['PAIR.json']=raw_pair
    def audit(folder):
        require(folder.is_dir() and not folder.is_symlink()
                and {p.name for p in folder.iterdir()}==(set(resources.values())|extra|{RECEIPT}),
                'unexpected resources')
        artifact=folder/ARTIFACT
        manifest=folder/RECEIPT
        require(all(p.is_file() and not p.is_symlink() for p in folder.iterdir()),
                'invalid resources')
        content={k:(folder/v).read_bytes() for k,v in resources.items()}
        data=content['ZONE.CFG']
        require(all((folder/f).read_bytes()==blob for f,blob in expected.items()),
                'staged resource differs from pinned input')
        if a.address_lab is not None:
            verify({k:content[k] for k in FILES},ar['spec'],decode_bytes)
        states={'MP0':'BYTE_EXACT_PINNED_LAB_MP0','ZONE.CFG':'OFFLINE_ONE_ROW_TOKENIZER_FORMAT'}
        if a.fea_lab:
            profile.read_grid(content['FEA'])
            states['FEA']='NON_NATIVE_DIAGNOSTIC_GRID_ONLY_NO_CID'
        if a.pair_lab:
            states.update(RD='EXTERNAL_VERIFIED_PAIR_PIN_ONLY_NO_S8',CTY='EXTERNAL_VERIFIED_PAIR_PIN_ONLY_NO_REGISTRATION')
        states.update({k:'DETACHED_PREFIX_READBACK_NOT_BOUND_TO_S8' for k in resources if k not in states})
        zone=zone_lab.bind(base/CANDIDATE)
        fields=zone_lab.parse(data)
        require(zone['source_sha256']==inputs['source_sha256'] and fields==dict(key='khk',mask=1),
                'unexpected zone profile')
        return dict(schema='ncdr-detached-lab-resource-stage-v2',release='NO_GO',
            mountable=False, ready_for_optical_media=False, **zone,
            resources={k:dict(location=v,sha256=digest(content[k]),bytes=len(content[k]),verified=states[k])
                       for k,v in resources.items()},
            address_manifest_sha256=a.address_lab_sha256,
            unstaged_native_resources=[r for r in NATIVE_RESOURCES if r not in resources],
            native_registration=False)
    if a.mode=='confluence-resource-verify':
        result=audit(out)
        require((out/RECEIPT).read_bytes()==canonical(result),'resource receipt mismatch')
        return result
    require(not out.exists(),'resource stage already exists')
    with tempfile.TemporaryDirectory(prefix='.map-factory-',dir=out.parent) as d:
        folder=Path(d)/'stage'
        folder.mkdir()
        for f,data in expected.items():write_new(folder/f,data)
        zone_lab.write(base/CANDIDATE,folder/'ZONE.CFG')
        (folder/'ZONE.CFG').rename(folder/ARTIFACT)
        write_new(folder/RECEIPT,b'')
        result=audit(folder)
        (folder/RECEIPT).unlink()
        write_new(folder/RECEIPT,canonical(result))
        require(not out.exists(),'resource stage already exists')
        folder.rename(out)
    return result
