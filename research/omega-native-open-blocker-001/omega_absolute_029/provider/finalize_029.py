"""Summarize already executed dated physical tests and run real CLI & generation-refusal checks."""
import argparse,json,subprocess,sys,tempfile
from pathlib import Path
from typed_physical_query_029 import TypedCrossResourceSession,pack
from cross_resource_session_029 import modules,at,term,need
from dated_provider_029 import hp
from verify_cross_029 import receipt
PROFILES=['pisochyn','kharkiv','dnipro','kryvyi-rih','multiregion-windows']
def finish(base,work,jroot,sroot,out):
    v,_=modules(base);rows=[];cli=[];rejections=[]
    for prof in PROFILES:
        g=[];expected=None
        for l in 'ab':
            tag=prof+'-'+l;a=json.loads((work/(tag+'.json')).read_bytes());b=json.loads((work/('typed-'+tag+'.json')).read_bytes())
            pair=(a['actual_search_to_s0_sha256'],a['typed_s7']['source_key_rd_multiplicity_sha256'],b['query_logical_sha256'])
            if l=='a':expected=pair
            else:need(expected==pair,'logical disagreement across physical editions')
            need(b['returned_physical_s7']==a['typed_s7']['emitted_physical_s7_fields'],'typed endpoint replay not exhaustive')
            g.append({'detached_input_and_transposition':a,'direct_typed_provider':b})
        rows.append({'profile':prof,'editions':g,'all_three_logical_comparisons_match':True})
    receipt(out,'DATED-CROSS-RESOURCE-029.json',{'scope':'Ten physical editions, five overlapping or disjoint-window profiles, not additive territory. Direct actual physical queries of 029 S7+S5 suffix bits+S0/S2. No complete dated MP0/FEA navigation/permissions inferred.','profiles':rows})
    spath=Path(__file__).resolve().parent
    for prof in ('pisochyn','multiregion-windows'):
        tag=prof+'-b';dst=work/('typed-'+tag+'.NON_DRIVABLE');qpin=json.loads((work/('typed-'+tag+'.json')).read_bytes())['pack_pin']
        with v.baseline(base).Bundle(base,dst,qpin) as b,TypedCrossResourceSession(base,v.Provider(b)) as s:
            import struct
            ci,word=struct.unpack('<I20x36s',at(s.files['RD'],94,60));city=term(at(s.files['CTY'],94+178*ci+34,76)).decode();road=term(word).decode()
        cp=subprocess.run([sys.executable,'-B',str(spath/'typed_physical_query_029.py'),'find',str(base),str(dst),qpin,city,road],capture_output=True,check=True);q=json.loads(cp.stdout)
        need(q['match']['rd']==0 and q['edges'] and not q['complete_mp0'],'wrong actual CLI response')
        cli.append({'profile':prof,'layout':'b','command':'typed_physical_query_029.py find BASE PACK PIN CITY STREET','exit_code':cp.returncode,'city':city,'street':road,'physical_slot_occurrences':len(q['edges']),'scope':q['graph_status']})
    pp='pisochyn';aa=json.loads((work/(pp+'-a.json')).read_bytes());bb=json.loads((work/(pp+'-b.json')).read_bytes());bf=pp+'-b';af=pp+'-a';ra=work/('rebound-'+af+'.NON_DRIVABLE');rb=work/('rebound-'+bf+'.NON_DRIVABLE')
    with tempfile.TemporaryDirectory() as td:
        td=Path(td)
        def reject(name,pinb,search,ss,joined,jp,reb,rp,why):
            try:pack(base,work/('dated-'+af+'.NON_DRIVABLE'),pinb,ss,sroot/(search+'.NON_DRIVABLE')/'EDITION.json',jroot/(joined+'.NON_DRIVABLE.sqlite'),jp,reb,rp,td/name)
            except ValueError as e:
                need(why in str(e) and not (td/name).exists(),'unexpected failure or activation');rejections.append({'control':name,'actual':str(e),'activated':False});return
            raise AssertionError(name+' unexpectedly accepted')
        reject('wrong-s7-parent-edition',aa['pin'],af,aa['externally_supplied_search_pin'],af,aa['new_joined_field_pin'],rb,hp(rb/'EDITION.json'),'supported only')
        reject('wrong-typed-slot-generation',aa['pin'],af,aa['externally_supplied_search_pin'],bf,bb['new_joined_field_pin'],ra,hp(ra/'EDITION.json'),'supported only')
        reject('issuer-manifest-mismatch',aa['pin'],bf,aa['externally_supplied_search_pin'],af,aa['new_joined_field_pin'],ra,hp(ra/'EDITION.json'),'wrong search declaration')
    receipt(out,'TYPED-CLI-AND-REFUSALS-029.json',{'host_only':True,'typed_physical_cli':cli,'rejected_on_new_edition_assembly':rejections,'native_acceptance':False})
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('base','work','joined_root','search_root','out'):p.add_argument(n,type=Path)
    a=p.parse_args();finish(a.base,a.work,a.joined_root,a.search_root,a.out)
