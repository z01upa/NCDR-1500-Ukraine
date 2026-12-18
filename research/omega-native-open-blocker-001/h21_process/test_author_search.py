"""Synthetic structural controls. No OEM runtime, external bytes, roads or addresses."""
from struct import pack, pack_into
import unittest

from author_search import compile_shards, records, verify_shards, LEGACY_PREFIX

def table(kind, rows):
    b = b"".join(rows)
    return LEGACY_PREFIX + pack("<HII", kind,len(rows),94+len(b)) + b

def sample_cty():
    # Reverse CTY ordinal order relative to CT/CL display order.
    return table(3, [pack("<I30x36s108x", 0,b"BETA"), pack("<I30x36s108x",1,b"ALFA")])

def sample_rd():
    return table(4, [pack("<IIiiii36s", i,0,0,0,1,1,name)
                     for i,name in [(0,b"SAME"),(1,b"BOOK"),(0,b"Z"),(1,b"SAME"),(1,b"BOOKLET")]])

class SearchTests(unittest.TestCase):
    def setUp(self):
        self.cty, self.rd = sample_cty(), sample_rd()
        self.out, self.fragments, self.waiting = compile_shards(self.cty,self.rd)

    def test_city_local_road_names_and_prefix_terminal(self):
        report = verify_shards(self.out,self.cty,self.rd)
        self.assertEqual(report["repeated_keys_in_distinct_cities"], 1)
        self.assertEqual([report["road_domains"][c]["roads"] for c in ("ALFA","BETA")],[3,2])
        cl, rl = records(self.out["CL"],"CL"), records(self.out["RL"],"RL")
        self.assertEqual([int.from_bytes(x[:4],"little") for x in cl],[1,0])
        self.assertEqual([int.from_bytes(x[:4],"little") for x in rl],[1,4,3,0,2])
        self.assertEqual(len(self.waiting),0)

    def test_cross_city_same_name_does_not_authenticate_rd_ordinal(self):
        mod = bytearray(self.out["RL"])
        pack_into("<I",mod,94+61*2,0)  # same name, wrong municipality
        with self.assertRaisesRegex(ValueError,"wrong city or RD ordinal"):
            verify_shards(dict(self.out,RL=bytes(mod)),self.cty,self.rd)

    def test_cl_rt_pointer_swap_rejected(self):
        mod = bytearray(self.out["CL"])
        a,b=94+40,94+44+40
        mod[a:a+4],mod[b:b+4]=mod[b:b+4],mod[a:a+4]
        with self.assertRaisesRegex(ValueError,"RT partition mismatch"):
            verify_shards(dict(self.out,CL=bytes(mod)),self.cty,self.rd)

    def test_prefix_cache_corruption_is_not_hidden_by_label_tables(self):
        mod = bytearray(self.out["RT"])
        mod[106+14] = ord("!")
        with self.assertRaisesRegex(ValueError,"trie byte differs"):
            verify_shards(dict(self.out,RT=bytes(mod)),self.cty,self.rd)

    def test_missing_city_rd_stays_unemitted(self):
        only_ct,frags,pending=compile_shards(self.cty)
        self.assertEqual(set(only_ct),{"CT"})
        self.assertEqual([len(f) for f in frags],[40,40])
        self.assertEqual(pending,[1,0])
        rd_same_city=table(4,[pack("<IIiiii36s",0,0,0,0,1,1,b"SAME")])
        with self.assertRaisesRegex(ValueError,"no authored road domain for every city"):
            compile_shards(self.cty,rd_same_city)

    def test_no_opaque_cty_mutation(self):
        bad=bytearray(self.cty)
        pack_into("<I",bad,98,11)
        with self.assertRaisesRegex(ValueError,"unsupported geography"):
            compile_shards(bytes(bad))

if __name__ == "__main__":
    unittest.main()
