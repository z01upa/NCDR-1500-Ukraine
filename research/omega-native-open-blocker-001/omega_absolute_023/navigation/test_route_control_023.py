"""Independent fixtures and end-to-end CLI, not new H26 graph profiles."""
import hashlib
import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as E
from pathlib import Path
from route_control_023 import UNIT, inspect_sequence

HERE = Path(__file__).resolve().parent


def leg(w,a,b,s=0,e=UNIT):
    return {"way":w,"a":a,"b":b,"start":s,"end":e}


def add(db,k,i,t=None,mem=()):
    db.execute("INSERT INTO objects VALUES(?,?,?)",(k,i,json.dumps(t or {})))
    db.executemany("INSERT INTO refs VALUES(?,?,?,?,?,?)",[(k,i,j,*r) for j,r in enumerate(mem)])


def rb(rule="only_right_turn",extra=None,via=None):
    db=sqlite3.connect(":memory:")
    db.executescript("CREATE TABLE objects(kind,id,tags,PRIMARY KEY(kind,id)); "
                     "CREATE TABLE refs(owner_kind,owner_id,ordinal,target_kind,target_id,role);")
    for i in range(1,7): add(db,"node",i)
    for w,a,b in [(10,1,2),(20,2,3),(30,2,4),(40,4,3),(50,5,3)]:
        add(db,"way",w,{"highway":"service"},[("node",a,""),("node",b,"")])
    if rule:
        add(db,"relation",100,{"type":"restriction","restriction":rule,**(extra or {})},
            [("way",20,"to"),("way",10,"from"),*(via or [("node",2,"via")])])
    return db


class SequenceTest(unittest.TestCase):
    def test_mandatory_vs_forbidden_and_reverse(self):
        a,b,c=leg(10,1,2,300000),leg(20,2,3,0,400000),leg(30,2,4,0,400000)
        for rule,expected in [("only_right_turn",["NO_BLOCKER_IN_SCOPE","BLOCKED"]),
                              ("no_right_turn",["BLOCKED","NO_BLOCKER_IN_SCOPE"])]:
            with self.subTest(rule=rule):
                db=rb(rule)
                self.assertEqual([inspect_sequence(db,[a,q])["status"] for q in (b,c)],expected)
                reverse=inspect_sequence(db,[leg(20,3,2,600000),leg(10,2,1,0,700000)])
                self.assertEqual(reverse["status"],"NO_BLOCKER_IN_SCOPE")
                self.assertFalse(reverse["grants_road_permission"]); self.assertFalse(reverse["native_route"])

    def test_unrecognized_conditions_and_ordered_via(self):
        for extra in [{"restriction:conditional":"no_left_turn @ (wet)"},{"except":"bus"},
                      {"restriction:motorcar":"no_left_turn"},{"day_on":"Monday"}]:
            r=inspect_sequence(rb(extra=extra),[leg(10,1,2),leg(20,2,3)])
            self.assertEqual(r["status"],"HELD")
        db=rb(via=[("way",30,"via"),("way",40,"via")])
        r=inspect_sequence(db,[leg(10,1,2),leg(30,2,4),leg(40,4,3)])
        self.assertEqual(r["status"],"HELD")
        self.assertEqual([j[1] for j in r["reasons"][0]["ordered_members"] if j[2]=="via"],[30,40])
        self.assertEqual(inspect_sequence(rb("no_new_rule"),[leg(10,1,2),leg(20,2,3)])["status"],"HELD")

    def test_typed_connectivity_and_partial_splice(self):
        db=rb()
        for route in [[leg(10,1,2,0,300000),leg(20,2,3)], [leg(10,1,2),leg(20,2,3,200000)],
                      [leg(10,1,2),leg(50,5,3)],[leg(10,1,3)],[leg(99,1,2)]]:
            q=inspect_sequence(db,route)
            self.assertEqual(q["status"],"HELD"); self.assertFalse(q["diagnostic_overlay_eligible"])
        for partial in [(20,10),(-1,50),(0,UNIT+1),(False,11)]:
            with self.assertRaises(ValueError): inspect_sequence(db,[leg(10,1,2,*partial)])
        db.execute("DELETE FROM objects WHERE kind='way' AND id=20")
        self.assertEqual(inspect_sequence(db,[leg(10,1,2),leg(30,2,4)])["status"],"HELD")

    def test_reverse_way_qualifiers_and_gates(self):
        db=rb(None)
        for direction,expected in [("yes",["NO_BLOCKER_IN_SCOPE","BLOCKED"]),("-1",["BLOCKED","NO_BLOCKER_IN_SCOPE"]),
                                   ("alternating",["HELD","HELD"])]:
            db.execute("UPDATE objects SET tags=? WHERE kind='way' AND id=10",(json.dumps({"oneway":direction}),))
            self.assertEqual([inspect_sequence(db,[leg(10,a,b)])["status"] for a,b in [(1,2),(2,1)]],expected)
        db.execute("UPDATE objects SET tags=? WHERE kind='node' AND id=2",('{"barrier":"gate"}',))
        db.execute("UPDATE objects SET tags='{}' WHERE kind='way' AND id=10")
        self.assertEqual(inspect_sequence(db,[leg(10,1,2)])["status"],"HELD")

    def test_conflict_cannot_choose_arbitrarily(self):
        db=rb("only_right_turn")
        add(db,"relation",101,{"type":"restriction","restriction":"only_left_turn"},
            [("node",2,"via"),("way",10,"from"),("way",30,"to")])
        candidate=inspect_sequence(db,[leg(10,1,2),leg(20,2,3)])
        self.assertEqual(candidate["status"],"HELD")
        self.assertIn("CONFLICTING_NODE_TURN_RELATIONS",{r["reason"] for r in candidate["reasons"]})

    def test_real_importer_to_cli(self):
        road=HERE.parent/"road"
        if not (road/"osm_index_023.py").is_file():
            self.skipTest("road source importer unavailable")
        sys.path.insert(0,str(road))
        from osm_index_023 import build_index
        src=rb()
        x=E.Element("osm",version="0.6",generator="omega023-fictional")
        for kind,ident,raw in src.execute("SELECT kind,id,tags FROM objects ORDER BY CASE kind WHEN 'node' THEN 0 WHEN 'way' THEN 1 ELSE 2 END,id"):
            meta={"id":str(ident),"version":"1"}
            if kind=="node": meta.update(lat="0.00",lon=("0.0000%d"%ident))
            el=E.SubElement(x,kind,meta)
            for k,n,role in src.execute("SELECT target_kind,target_id,role FROM refs WHERE owner_kind=? AND owner_id=? ORDER BY ordinal",(kind,ident)):
                if kind=="way": E.SubElement(el,"nd",ref=str(n))
                else: E.SubElement(el,"member",type=k,ref=str(n),role=role)
            for k,v in json.loads(raw).items(): E.SubElement(el,"tag",k=k,v=v)
        with tempfile.TemporaryDirectory() as t:
            t=Path(t); xml=t/"control.osm"; d=t/"index.sqlite"
            xml.write_bytes(E.tostring(x,encoding="utf-8",xml_declaration=True))
            build_index(xml,d,format="xml",expected_sha256=hashlib.sha256(xml.read_bytes()).hexdigest())
            for dst,status in [(leg(30,2,4,0,200000),"BLOCKED"),(leg(20,2,3,0,500000),"NO_BLOCKER_IN_SCOPE")]:
                sequence=t/"sequence.json"; sequence.write_text(json.dumps([leg(10,1,2,450000),dst]))
                result=subprocess.run([sys.executable,"-B",str(HERE/"route_control_023.py"),str(d),str(sequence)],check=True,capture_output=True)
                receipt=json.loads(result.stdout)
                self.assertEqual(receipt["status"],status)
                self.assertEqual([o["relation"] for o in receipt["evaluated_node_turns"]],[100])
                self.assertFalse(receipt["diagnostic_overlay_eligible"])
                self.assertEqual(receipt["source_index_receipt"]["source_sha256"],hashlib.sha256(xml.read_bytes()).hexdigest())

if __name__=="__main__": unittest.main(verbosity=2)
