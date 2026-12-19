from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase

from rom_dependency_inventory import Module, Section, closure, pin, resolve

class InventoryControls(TestCase):
    def test_dependency_cycle_not_infinite(self):
        self.assertEqual(closure(["a"],{"a":["c","b"], "b":["a"], "c":["c"]}),["a","b","c"])

    def test_zero_rva_not_a_valid_export(self):
        m=SimpleNamespace(symbols={},exports={},export_holes={6})
        self.assertEqual(resolve({"a":m},"a",None,6),
                         (None,"zero_rva_in_rom_export_table"))

    def test_missing_library_not_pretended(self):
        self.assertEqual(resolve({},"b",None,7),(None,"library_not_in_rom_module_table"))

    def test_well_typed_ordinal_and_named_forward(self):
        pointer={"link_va": 0x12000, "slot_va": 0x02012000}
        a=SimpleNamespace(symbols={"X":9},exports={9:{"forwarder":"b.#2"}},export_holes=set())
        b=SimpleNamespace(symbols={},exports={2:pointer},export_holes=set())
        self.assertEqual(resolve({"a":a,"b.dll":b},"a","X",None),(pointer,None))

    def test_forwarder_cycle_fails(self):
        a=SimpleNamespace(symbols={"X":9},exports={9:{"forwarder":"a.X"}},export_holes=set())
        with self.assertRaisesRegex(ValueError,"recursion"):
            resolve({"a":a},"a","X",None)

    def test_zero_only_inside_recorded_extent(self):
        m=Module.__new__(Module);m.name="control";m.sections=[Section(0,32,4,0,0,0,b"abc")]
        self.assertEqual(m.cstring(32),"abc")
        self.assertEqual(m.read(34,2),b"c\0")
        with self.assertRaisesRegex(ValueError,"unavailable"):
            m.read(35,2)
        with self.assertRaisesRegex(ValueError,"unterminated"):
            m.cstring(32,3)

    def test_pin_rejects_other_revision_before_parsing(self):
        with TemporaryDirectory() as d:
            p=Path(d)/"address_map.json";p.write_text("{}")
            with self.assertRaisesRegex(ValueError,"wrong address_map.json revision"):
                pin(p,"0"*64)
