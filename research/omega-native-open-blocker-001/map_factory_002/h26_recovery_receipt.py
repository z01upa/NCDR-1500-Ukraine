"""Public hash-only receipt of an already rebuilt, exact H26 laboratory reference."""
from argparse import ArgumentParser
from hashlib import file_digest
from pathlib import Path
import json
import platform
import zlib

ANCHOR = '0be0e2a960e89cdad8c0faa69f3219079fdc942f'
REPLAY_BASE = '1c937dffe827431830d9e3f531a2b9272e958f8d'
PINS = {
    'national_pbf': '82c23adb881ae522359af9fc11a2b95077ab089dd1d156ee38bb9bf0833e8dad',
    'historical_api_full': '61f69da58f4d6be3f6b64cd7ad6395f2b07caa23da729b2066b84f408327efb5',
    'kharkiv_geojson': '10125bd52bf074965229170f1cd999a1987aa02410cd3855bc1a43bf9887e2b8',
    'pisochyn_geojson': '3b30b87c9a9cf9907bd459d6ca1033a5e4f64c8065cfcdec8ddbec533d09023e',
    'frozen_kharkiv': 'b7cc34aca3cc7f7f492cc0b4d2fc19a65c8cf21b03387c9c36a8ee14501c9a52',
    'canonical_osm': 'a1287adb3e052d19b1bcc6b9175062ede088e88b298b107693cd08125edec741',
    'h6_archive': 'b1acf45d4e04e9dc44ccbd62a81aeec403db69972fe87614363fa3ab56c8555c',
    'h6_predecessor_mp0': '87c596e4690b1cbb1a922623670af3bc8cf8ad735078de79a137a233077990b0',
    'h6_build_receipt': 'f523df2362512bb40686adfcf7ed6eff2b259c3fb34180baa931a5cbdfd946dc',
    'h22_crosswalk': 'b5c33848cc1284677ed8aa92a865cf809724907443210173f219526c00eb822f',
    'h22_logical_receipt': 'ef7472f0de999997bada42689f8368ea8ea720f4a7f4ff94c9d6572e2f71f858',
    'h23_archive': 'b2a0f790a584129b45924071142719696759f57d522876998e97d28d616ddecc',
    'h26_mp0': '824ec2a50abba48c3657e8c894bba4d16c3dcb765140dad8b2298c7e0130b642',
    'h26_crosswalk': '1f7a77b642a6ecdd6fd221ae6cdb0674a66442c1d094ee2978274cb86c04b9e7',
}
def need(ok, why):
    if not ok:
        raise ValueError(why)
def identify(path):
    need(path.is_file(), 'required local file missing: '+path.name)
    with path.open('rb') as f:
        return {'bytes':path.stat().st_size,'sha256':file_digest(f,'sha256').hexdigest()}
def read_json(path):
    def unique(pairs):
        row=dict(pairs)
        need(len(row)==len(pairs),'duplicate property in '+path.name)
        return row
    return json.loads(path.read_bytes(),object_pairs_hook=unique)
def publish_receipt(repo, src, ref, national, h6):
    hist=repo/'research/omega-native-open-blocker-001'
    h26=ref/'H26'
    actual = {
        'national_pbf':national, 'kharkiv_geojson':src/'boundary.geojson',
        'pisochyn_geojson':src/'PISOCHYN-OSM-3559942-v35.geojson',
        'frozen_kharkiv':src/'envelope.CIVIL_ONLY.osm',
        'canonical_osm':ref/'DUAL-SOURCE.osm', 'h6_archive':h6,
        'h6_predecessor_mp0':ref/'DUAL-H6.mp0lab', 'h6_build_receipt':ref/'build/LAB_REVISION.json',
        'h22_crosswalk':ref/'DUAL-CROSSWALK.private.json',
        'h22_logical_receipt':ref/'H22-LOGICAL/DUAL-SEARCH-EVIDENCE.json',
        'h23_archive':ref/'H23-DISABLED/H23-DUAL-EIGHT.NON_DRIVABLE.zip',
        'h26_mp0':h26/'H26.NON_DRIVABLE.MP0.lab','h26_crosswalk':h26/'FINAL-CROSSWALK.private.json'
    }
    pinned={key:identify(path) for key,path in actual.items()}
    need(all(row['sha256']==PINS[key] for key,row in pinned.items()),'historical reference pin mismatch')
    union=src/'UNION.json'
    if not union.is_file():
        union=src/'UNION-M2.json'
    verified={}
    for stage,path,original in (
            ('union',union,hist/'h22_process/UNION.json'),
            ('h22_crosswalk',ref/'DUAL-CROSSWALK.json',hist/'h22_process/DUAL-CROSSWALK.json'),
            ('h23_manifest',ref/'H23-DISABLED/H23-MANIFEST.json',hist/'h23_process/CANONICAL-MANIFEST.json'),
            ('h26_transaction',h26/'TRANSACTION.json',hist/'h26_process/TRANSACTION.json')):
        val=identify(path)
        need(val==identify(original),'historical receipt differs: '+stage)
        verified[stage]=val
    tx=read_json(h26/'TRANSACTION.json')
    need(tx['release']=='NO_GO' and tx['physical_files']==8 and
         tx['installable'] is tx['drivable'] is tx['native_accepted'] is False,'invalid H26 state')
    need(identify(h26/'disabled/H26-LAB-MANIFEST.json')==verified['h26_transaction'],'disabled case manifest mismatch')
    resources={}
    for name,row in sorted(tx['resources'].items()):
        member=Path(row['file'])
        need(member.name==row['file'] and row['bound_to_mp0_sha256']==PINS['h26_mp0'],'mixed resource pin')
        have=identify(h26/'disabled'/member)
        need(have=={'bytes':row['bytes'],'sha256':row['sha256']},'resource mismatch: '+name)
        resources[name]=have
    need(len(resources)==8, 'wrong inventory')
    g=read_json(h26/'GRAPH-PROOF.json')
    rp=read_json(h26/'RESOURCE-PROOF.json')['resource_comparison']
    need(rp['exact_street_keys']==2976 and rp['street_prefixes']==30170 and
         rp['native_search_verified'] is rp['native_render_verified'] is False,
         'H26 historical resource readback mismatch')
    s=g['new_graph']
    need(s['logical_edges']==114653 and s['physical_s5']==116090 and s['source_heads']==106061
         and g['s7']['physical_associations']==44204 and s['reciprocal_pairs']==1437
         and g['new_catalogue_parcels']==82 and g['new_overflow_parcels']==0
         and g['mp0_version_plus64_unchanged'] is True
         and s['source_sha256']==PINS['canonical_osm'] and s['mp0_sha256']==PINS['h26_mp0'],
         'H26 reconstruction count/scope mismatch')
    observed_full=identify(src/'boundary.osm')['sha256']
    return dict(schema='map-factory-002-exact-h26-reference-recovery-v1',historical_h26_commit=ANCHOR,
                replay_code_commit=REPLAY_BASE,
                provenance=dict(
                    national_source_url='https://download.geofabrik.de/europe/ukraine/ukraine-261215.osm.pbf',
                    source_snapshot_utc='2026-12-15T21:21:14Z',replication_sequence=4999,
                    osm_attribution='© OpenStreetMap contributors, ODbL 1.0',
                    kharkiv_boundary=dict(relation=3154746,version=82,
                        currently_observed_full_xml_sha256=observed_full,
                        historical_full_xml_sha256=PINS['historical_api_full'],
                        full_xml_identical=observed_full==PINS['historical_api_full'],
                        historical_polygon_verified_exactly=True),
                    source_scan_optimization='exact-snapshot inclusive bounding checks / disk index / tagged callback filtering; final XML hashed'),
                pinned_file_readback=pinned,
                historical_receipts_byte_identical=verified, disabled_resources=resources,
                h26_inventory=dict(parcels=g['new_catalogue_parcels'],logical_edges=s['logical_edges'],
                                   physical_s5=s['physical_s5'],physical_s7=g['s7']['physical_associations'],
                                   reciprocal_pairs=s['reciprocal_pairs'],source_heads=s['source_heads'],
                                   max_raw_parcel_bytes=g['new_max_raw_parcel_bytes'],
                                   exact_street_keys=rp['exact_street_keys'],
                                   street_prefixes=rp['street_prefixes'],
                                   graph_identity_rows_sha256=s['records_sha256'],
                                   kosmichna_identity_sha256=g['s7']['pivot_same_source_identity'],
                                   kosmichna_keys=g['s7']['pivot_h26_keys']),
                release='NO_GO',installable=False,drivable=False,native_accepted=False,
                metric_new_transaction_claimed=False,iso_created=False,
                python=platform.python_version(),zlib_runtime=zlib.ZLIB_RUNTIME_VERSION)
def main():
    p=ArgumentParser(description=__doc__)
    for field in ('repo','src','ref','national','h6'):p.add_argument(field,type=Path)
    a=p.parse_args()
    print(json.dumps(publish_receipt(**vars(a)),ensure_ascii=False,sort_keys=True,indent=2))
if __name__=='__main__':main()
