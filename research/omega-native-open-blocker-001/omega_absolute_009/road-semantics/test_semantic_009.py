import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from osm_semantics_009 import (BASE,PBF,PYOSMIUM,SCHEMA,Obj,Selected,digest,metric_digest,parse_xml,
    recover,relation_projection_hash,relation_scope,render)
from mp0_semantic_binding_009 import (emit_ledger,evidence_tags,make_semantic_receipt,physical_edge,
    records,round_lattice,strict_json)


class SemanticTest(unittest.TestCase):
    def setUp(self):
        self.dir = Path(self.enterContext(TemporaryDirectory()))
        self.n = {101:Obj(5,(340000000,480000000),(('barrier','gate'),('motorcar:conditional','yes @ (sunrise-sunset)'))),
                  102:Obj(7,(340001000,480000000),(('layer','1'),)),
                  103:Obj(8,(340002000,480000000),())}
        self.w = {44:Obj(3,(102,101),(('bridge','yes'),('highway','residential'),('layer','1'),('oneway','-1'))),
                  55:Obj(4,(102,103),(('highway','secondary'),('motor_vehicle','no')))}
        self.r = {
          2:Obj(3,(('way',44,'from'),('node',102,'via'),('way',55,'to')),(('restriction','no_left_turn'),('type','restriction'))),
          3:Obj(4,(('way',44,'from'),('way',88,'via'),('way',55,'to')),(('restriction','only_straight_on'),('type','restriction'))),
          4:Obj(5,(('way',44,'from'),('way',55,'via'),('way',44,'to')),(('restriction','only_straight_on'),('type','restriction')))}
        self.full=Selected((330000000,470000000,350000000,490000000),self.n,self.w,self.r)
        self.old=Selected(self.full.bbox,{i:Obj(n.version,n.data,()) for i,n in self.n.items()},self.w,{})
        self.row={'parcel':2,'s5':13,'source_nodes':[101,102],'xy':[[3400000,4800000],[3400010,4800000]],
                  'length_units':123,'external':[False,False]}

    def test_roundtrip_order_and_unicode_tags(self):
        p=self.dir/'first.osm'
        q=self.dir/'second.osm'
        a=render(p,self.full)
        b=render(q,Selected(self.full.bbox,dict(reversed(list(self.n.items()))),self.w,self.r))
        self.assertEqual(a,b)
        self.assertEqual(parse_xml(p,a['sha256']),self.full)
        self.assertIn(b'barrier',p.read_bytes())
        self.assertNotIn(b'user=',p.read_bytes())

    def test_fresh_paths_and_no_xml_dtd_accepted(self):
        p=self.dir/'first.osm'
        a=render(p,self.full)
        with self.assertRaisesRegex(ValueError,'fresh'):
            render(p,self.full)
        p.write_bytes(p.read_bytes().replace(b'<osm ',b'<!DOCTYPE osm [<!ENTITY x "oops">]><osm '))
        with self.assertRaisesRegex(ValueError,'plain XML'):
            parse_xml(p,digest(p))

    def test_relation_scope_does_not_approve_routes(self):
        self.assertEqual([relation_scope(r,self.n,self.w) for r in self.r.values()],
            ['complete_simple_structure_not_authorized','unresolved_external_member','unresolved_via_way'])
        modal=Obj(1,self.r[2].data,(('except','bus'),*self.r[2].tags))
        self.assertEqual(relation_scope(modal,self.n,self.w),'requires_policy_review')
        self.assertEqual(relation_scope(Obj(1,(('relation',2,'via'),),self.r[2].tags),self.n,self.w),
                         'unresolved_nested_relation')

    def test_node_tags_and_nested_reverse_reach_pbf(self):
        import osmium
        f=self.dir/'synthetic.osm.pbf'
        o=osmium.SimpleWriter(str(f))
        for i,n in self.n.items():
            o.add_node(osmium.osm.mutable.Node(id=i,version=n.version,location=tuple(t/10**7 for t in n.data),tags=n.tags))
        for i,w in self.w.items():
            o.add_way(osmium.osm.mutable.Way(id=i,version=w.version,nodes=w.data,tags=w.tags))
        for i,r in self.r.items():
            o.add_relation(osmium.osm.mutable.Relation(id=i,version=r.version,members=tuple((k[0],n,m) for k,n,m in r.data),tags=r.tags))
        # #6 is a directly relevant multipolygon. Restriction #7 only references #6.
        # #8/#9 are cyclic references with no selected node/way and must stay outside.
        for rid,members,tags in ((6,[('w',44,'outer')],[('type','multipolygon')]),
            (7,[('r',6,'via')],self.r[2].tags),(8,[('r',9,'via')],self.r[2].tags),
            (9,[('r',8,'via')],self.r[2].tags)):
            o.add_relation(osmium.osm.mutable.Relation(id=rid,version=1,members=members,tags=tags))
        o.close()
        exact,census,scopes=recover(f,self.old)
        self.assertEqual(exact.nodes,self.n)
        self.assertEqual(exact.ways,self.w)
        self.assertEqual(set(exact.relations),{2,3,4,7})
        self.assertEqual(census['touching_via_nested_only'],1)
        self.assertEqual(census['restored_barrier_tags'],1)
        self.assertEqual(scopes['unresolved_nested_relation'],1)
        self.assertEqual(scopes['unresolved_via_way'],1)
        self.assertEqual(scopes['unresolved_external_member'],1)
        # Changed direction or version cannot rejoin the same geometry by ID.
        fake=Obj(self.w[44].version,self.w[44].data,tuple((k,'yes' if k=='oneway' else v) for k,v in self.w[44].tags))
        with self.assertRaisesRegex(ValueError,'way identity'):
            recover(f,Selected(self.old.bbox,self.old.nodes,{**self.w,44:fake},{}))
        fake_node=Obj(6,self.old.nodes[101].data,())
        with self.assertRaisesRegex(ValueError,'node identity'):
            recover(f,Selected(self.old.bbox,{**self.old.nodes,101:fake_node},self.w,{}))

    def test_oriented_binding_and_reciprocal_copy(self):
        xy=tuple(self.n[x].data for x in (102,101))
        a=dict(self.row,external=[True,False])
        b=dict(self.row,parcel=7,s5=0,external=[False,True])
        found=physical_edge([b,a],(102,101),xy)
        self.assertEqual([r['parcel'] for r in found],[2,7])
        self.assertEqual([r['wire_orientation_vs_osm'] for r in found],[-1,-1])
        with self.assertRaisesRegex(ValueError,'missing reciprocal'):
            physical_edge([a],(102,101),xy)
        with self.assertRaisesRegex(ValueError,'mismatched reciprocal'):
            physical_edge([a,dict(b,length_units=999)],(102,101),xy)

    def test_numeric_key_collision_rejected(self):
        row=dict(self.row,source_nodes=[102,103],xy=[[3400010,4800000],[3400020,4800000]])
        with self.assertRaisesRegex(ValueError,'conflicting source identities'):
            list(records({(44,0):[self.row],(55,0):[row]},self.full))

    def test_semantic_row_preserves_way_version_directed_nodes_and_barrier(self):
        rows=list(records({(44,0):[self.row]},self.full))
        r,stats=rows[0]
        self.assertEqual(r['source'],{'way':44,'version':3,'ordinal':0,'nodes':[102,101]})
        self.assertEqual(r['source_identity_sha256'],metric_digest(r['source']))
        self.assertIn(['oneway','-1'],r['way_semantics'])
        self.assertIn(['barrier','gate'],r['node_semantics'][1])
        self.assertIn(['motorcar:conditional','yes @ (sunrise-sunset)'],r['node_semantics'][1])
        self.assertEqual(stats['touching_unresolved_restriction_edges'],1)

    def test_forged_receipt_rejected_even_if_source_hash_looks_valid(self):
        good={'schema':SCHEMA,'base_commit':BASE,'pyosmium':PYOSMIUM,
              'input':{'pbf_sha256':PBF,'road_xml_sha256':'A'},
              'semantic_xml':{'sha256':'B','bytes':500},'census':{},'relation_scopes':{},
              'relation_projection_sha256':relation_projection_hash(self.full),
              'source_bbox_e7':list(self.old.bbox),
              'exact_node_and_way_records':True,'exact_direct_and_transitive_touching_restriction_records':True,
              'routing_certified':False,'route_coverage_receipt_issued':False,
              'siemens_semantic_fields_written':False,'release':'NO_GO'}
        args=dict(road_xml_sha='A',road=self.old,semantic=self.full,census={},scopes={},
                  sem_file={'sha256':'B','bytes':500})
        make_semantic_receipt(good,**args)
        with self.assertRaisesRegex(ValueError,'forged'):
            make_semantic_receipt(dict(good,routing_certified=True),**args)
        with self.assertRaisesRegex(ValueError,'forged'):
            make_semantic_receipt(dict(good, input={'pbf_sha256':PBF,'road_xml_sha256':'C'}),**args)

    def test_ledger_with_no_output_on_physical_census_drift(self):
        p=self.dir/'result.jsonl'
        caps={'physical_s5':2,'logical_edges':1,'reciprocal_pairs':0}
        with self.assertRaisesRegex(ValueError,'coverage drift'):
            emit_ledger(p,{(44,0):[self.row]},self.full,{},caps)
        self.assertFalse(p.exists())
        caps['physical_s5']=1
        emit_ledger(p,{(44,0):[self.row]},self.full,{'mp0_sha256':'a'*64},caps)
        rows=[json.loads(s) for s in p.read_text().splitlines()]
        self.assertEqual(rows[0]['binding']['mp0_sha256'],'a'*64)
        self.assertFalse(rows[0]['routing_certified'])
        self.assertEqual(rows[1]['physical'][0]['s5'],13)

    def test_tie_even_and_duplicate_json(self):
        self.assertEqual([round_lattice(i) for i in [-250,-150,-50,50,150,250]],[ -2,-2,0,0,2,2])
        with self.assertRaisesRegex(ValueError,'duplicate JSON'):
            strict_json(b'{"x":1,"x":2}')


if __name__=='__main__':
    unittest.main()
