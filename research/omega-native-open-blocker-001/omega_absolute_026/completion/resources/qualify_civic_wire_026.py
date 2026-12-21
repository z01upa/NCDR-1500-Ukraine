"""Exhaustive actual search acceptance. Public output aggregates; never addresses or typed IDs."""
import collections,hashlib,json,os,shutil,sqlite3,sys,tempfile
from contextlib import closing
from pathlib import Path
from civic_wire_026 import Catalogue,asjson,pin,must,check

def run(repo,A,B):
    repo=Path(repo);A=Path(A);B=Path(B); ah=pin(A/'MANIFEST.json');bh=pin(B/'MANIFEST.json')
    must(ah!=bh,'same edition instead of changed physical order')
    files=['CT.fragment','CL.fragment','RT.fragment','RL.fragment','civic.sqlite']
    changed=[k for k in files if pin(A/k)!=pin(B/k)]
    must(changed==['CL.fragment','RT.fragment','RL.fragment'],'physical order change did not propagate exactly')
    stats=collections.Counter(); packed={}
    with closing(Catalogue(repo,A,ah)) as a, closing(Catalogue(repo,B,bh)) as b:
        c=a.db; groups=collections.defaultdict(list)
        for city,rd,h,k,i,v in c.execute('select * from claim order by city,rd,house,kind,id,version'):
            groups[(city,rd,h)].append((k,i,v))
        for key,expect in groups.items():
            city,rd,h=key
            for x in (a,b):
                hits=x.search(x.a.CITY_INFO[city][3],x.reverse[city,rd].decode('ascii'),h)
                must([(r['kind'],r['id'],r['version']) for r in hits]==expect,'search differs from exact input ledger')
                must(all(not r['route_target'] and r['vehicle']==r['position']==r['side']==r['stop']==r['oem_address_encoding']=='UNCONFIRMED' for r in hits),'evidence promotion')
            stats['exact_literal_queries_per_layout']+=1
            stats['claim_objects_per_layout']+=len(expect)
            stats['ambiguous_groups_preserved']+=int(len(expect)>1)
        for city,alias,rd in c.execute('select * from alias'):
            cnt=c.execute('select count(*) from claim where city=? and rd=?',(city,rd)).fetchone()[0]
            for x in (a,b):
                rows=x.search(x.a.CITY_INFO[city][2],alias)
                must(len(rows)==cnt and all(r['historic_rd']==rd for r in rows),'Ukrainian or owner alias divergence')
            stats['ukrainian_domain_aliases_queried_per_layout']+=1
        for name,city,rd in [('kharkiv',0,1106),('pisochyn',1,2877)]:
            got=a.search(a.a.CITY_INFO[city][2],a.reverse[city,rd].decode())
            packed[name]={'historic_rd':rd,'total_claims':len(got),'distinct_literal_keys':len({r['house'] for r in got}),'route_targets':0}
        target=a.reverse[0,1106].decode();must(len(a.search('Харків',target,'23А'))==1 and not a.search('Харків',target,'23A') and len(a.search('Харків',target,'23'))==4,'literal suffix or duplicates lost')
        must(not a.search('Невизначений адміністративний домен',target,'23'),'unknown domain not refused')
    neg=[]
    with tempfile.TemporaryDirectory() as temp:
        root=Path(temp)
        for name in changed:
            for f in [*files,'MANIFEST.json']:shutil.copyfile((B if f==name else A)/f,root/f)
            try: Catalogue(repo,root,ah)
            except ValueError:neg.append('mixed '+name)
            else:raise AssertionError('mixed member accepted')
        try: Catalogue(repo,B,ah)
        except ValueError:neg.append('valid foreign generation')
        else:raise AssertionError('foreign generation accepted')
    return {'schema':'omega026b-civic-wire-readback/1','source_snapshot':'STRICT HISTORIC H26 (not December 19)','source_archive_sha256':a.a.H26,'osm_xml_sha256':a.a.SOURCE,'release':'BLOCKER 001 / NO_GO','two_distinct_layouts':{'A_sha256':ah,'B_sha256':bh,'changed_files':changed,'member_sizes':{f:(A/f).stat().st_size for f in files},'verified_file_sha256':{e:json.loads((p/'MANIFEST.json').read_bytes())['file_sha256'] for e,p in [('A',A),('B',B)]}},'logical_claims_sha256':json.loads((A/'MANIFEST.json').read_bytes())['records_sha256'],'scope':check(repo,A,ah),'readback':stats,'prior_street_chain_intersection':packed,'negatives':neg,'physical_search_subset':'14-byte CT and RT tries; CTY/RD ordinals, CL offsets and RL ranges. No headers or OEM validity claim.','real_s8':0,'route_targets':0,'stationary_stopping_points':0,'native_oem_sessions':0,'private_records_published':0}
if __name__=='__main__': print(json.dumps(run(*sys.argv[1:]),indent=2,sort_keys=True,ensure_ascii=False))
