"""Reconcile regional measurements across independent, pinned evidence generations. No gate promotions."""
import argparse,json
from contextlib import closing
from pathlib import Path
import acceptance_store as S

def scopes(db):
    # Single read transaction across both (possibly inactive) published evidence generations.
    db.execute('begin')
    try:
        for pin in S.BASES.values():S.verify(db,S.PUBLIC,pin)
        pins={}
        def get(v,n):
            (h,b),=db.execute('select h,b from member join content using(h) where slot=? and pin=? and name=?',(S.PUBLIC,S.BASES[v],n))
            S.check(S.digest(b)==h,'stored evidence changed')
            pins[v+'/'+n]=h
            return json.loads(b)
        src=get('025','geometry/SOURCE-COMPLETENESS.json')
        neutral=get('025','geometry/REGIONAL-BUILD-RECEIPTS.json')
        geom=get('026','geometry/REGIONAL-FIELD-TWINS.json')
        fea=get('026','navigation/REGIONAL-STROKE-RECEIPTS.json')
        roles=get('026','resources/RESOURCE-STATUS.json')
        pkg={x['profile']:x for x in get('026','regression/MASTER-FIVE-TWINS-026.json')['profiles']}
        oem=get('026','platform/OEM-EXECUTION-STATUS.json');sdk=get('026','provider/SDK-NATIVE-QUALIFICATION.json')
        S.check(geom.keys()==fea.keys()==pkg.keys()==neutral.keys(),'profile-set mismatch')
        S.check(src['omissions']['ref_occurrences_missing_from_pinned_national']+src['omissions']['ref_occurrences_omitted_locally_present_nationally']==src['index']['missing_refs'],'source omission balance')
        regs={}
        for name in sorted(geom):
            a,b,c=geom[name],fea[name],pkg[name];nr=neutral[name]['runs']
            S.check(len(nr)==2 and nr[0]['sqlite_sha256']==nr[1]['sqlite_sha256']==a['geometry_sha256']==b['geometry_sha256']==c['source_geometry_sha256'],'edition mismatch')
            S.check(len({r['verify']['source_sha256'] for r in nr}|{a['source_sha256'],b['source_sha256'],src['index']['source_sha256']})==1,'source mismatch')
            S.check(a['edge_fields']==c['oriented_stroke_matches']==c['segments'] and a['mp0'] is False,'field crosswalk')
            S.check(nr[0]['verify']['counts']['segments']==b['source_segments']==b['wire_records']+sum(b['held'].values()),'regional graphics not accounted')
            regs[name]={'source_geometry_sha256':a['geometry_sha256'],'geometry_segments':b['source_segments'],'way_id':a['way_id'],
                       'detached_s5_one_way':a['edge_fields'],'closed_s4_one_way':a['closed_s4'],'held_s4_one_way':a['withheld_s4'],
                       'detached_fea_all_ways':b['wire_records'],'held_fea_all_ways':b['held'],
                       'regional_fea_bytes':b['detached_wire_bytes'],'regional_fea_write':b['writer_process'],'regional_fea_read':b['reader_process'],
                       'whole_resource_count_new':0,'one_way_sample_payload_bytes':c['readback']['bytes']}
        S.check(roles['full_new_resource_roles']==0 and roles['real_S8']==0 and roles['native_execution_evidence'] is False and not oem['cold_boot_confirmed'] and sdk['native_rom_bytes']==0,'unreviewed readiness change')
        return {'scope':'reconciliation of two previously published independently hashed measurement sets; not a new regional compile',
            'source':'SOURCE_READY for pinned source bytes, not all references','geometry':'GEOMETRY_READY within five declared windows only',
            'semantics':'SEMANTICS_PARTIAL','resources':'RESOURCE_LAB_READY (detached fields only)',
            'native':'NATIVE_FORMAT_UNVERIFIED','OEM':'OEM_BLOCKED_EXTERNAL','physical':'PHYSICAL_NO_GO','never_promote_across_scopes':True,
            'omissions_at_025':src['omissions'],'regions':regs,'inputs_sha256':pins,
            'not_an_intercity_corridor':True,'whole_new_resources':roles['full_new_resource_roles'],'real_S8':roles['real_S8']}
    finally:db.rollback()
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('database',type=Path);a=p.parse_args()
    with closing(S.conn(a.database)) as db:print(json.dumps(scopes(db),ensure_ascii=False,indent=2,sort_keys=True))
