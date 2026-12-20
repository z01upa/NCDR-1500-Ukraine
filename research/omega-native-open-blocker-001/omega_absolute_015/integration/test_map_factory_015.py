"""Independent integration, transport and refusal tests."""
import hashlib
import io
import struct
import unittest
import zlib

import author_handoff_015 as authored
import map_factory_015 as factory
import source_handoff_015 as src


class PlanTest(unittest.TestCase):
    def test_all_stage_dependencies_expanded(self):
        all_steps = factory.plan("campaign")
        self.assertEqual(len(all_steps), 10)
        self.assertEqual(tuple(all_steps["diagnosis"]["after"]), ("system", "author", "original"))
        self.assertTrue(all(set(r["after"]) <= all_steps.keys() for r in all_steps.values()))

    def test_held_no_peer_or_oem_invocation(self):
        self.assertEqual(set(factory.plan("held")), {"h26", "revision"})

    def test_original_no_fictional_mixing(self):
        self.assertEqual(set(factory.plan("original")), {"atlas", "navigation", "original"})

    def test_author_explicit_scope(self):
        self.assertEqual(set(factory.plan("author")), {"author", "road", "resources", "h26", "revision"})

    def test_no_promotions_through_diagnosis(self):
        d = factory.diagnosis(factory.plan("campaign"))
        self.assertEqual(d["release"], factory.NO_GO)
        self.assertEqual(d["gates_promoted"], [])
        self.assertEqual(len(d["bounded_components_replayed"]), 5)
        self.assertEqual(set(d["unresolved_frontier"]), {"A01","B02","C01","D01","E01"})
        self.assertFalse(any(d[k] for k in factory.FLAGS))

    def test_peer_may_not_assert_live(self):
        for k in ("live_provider", "live_w32a", "iso_written", "route_calculation_live", "physical_observation"):
            with self.subTest(field=k), self.assertRaises(ValueError):
                factory.require_scope({k:True})

    def test_peer_may_not_bypass_gate(self):
        for k in ("new_gates_promoted", "gates_promoted", "new_full_release_criteria"):
            with self.subTest(field=k), self.assertRaises(ValueError):
                factory.require_scope({k:["D01"]})

    def test_held_status_not_guessed_for_partial_profile(self):
        self.assertEqual(set(factory.role_status({}).values()), {"not-in-this-profile"})

    def test_original_identity_order_mismatch_refused(self):
        n = {"original":{"iso_sha256":src.ISO_SHA, "mp0_sha256":src.MP0[2]}}
        a = {"original_iso_sha256":"0"*64, "source_fea_sha256":"1"*64}
        with self.assertRaisesRegex(ValueError, "mixed original"):
            src.bind("unused",n,a)


class WireTest(unittest.TestCase):
    @staticmethod
    def sample():
        s = (b"NON-DRIVABLE\0" + bytes(40))*6
        z = zlib.compress(s)
        return s, struct.pack("<4sIIIII",b"zip\x01",3072,len(s),len(z),24,24+len(z)) + z

    def test_authored_zip_exact(self):
        s, data = self.sample()
        self.assertEqual(authored.zip1(data), (s,1))

    def test_short_or_trailing_zip_refused(self):
        _, b = self.sample()
        for odd in (b[:-1], b+b"\0", b[:20]):
            with self.subTest(size=len(odd)), self.assertRaises(ValueError):
                authored.zip1(odd)

    def test_zip_false_logical_size_refused(self):
        _, b = self.sample()
        after = bytearray(b)
        after[8] ^= 1
        with self.assertRaises(ValueError):
            authored.zip1(bytes(after))

    def test_zip_extra_stream_with_matching_directory_refused(self):
        _, b = self.sample()
        add = zlib.compress(b"unknown")
        after = bytearray(b)
        struct.pack_into("<I",after,12,len(b)-24+len(add))
        struct.pack_into("<I",after,20,len(b)+len(add))
        with self.assertRaisesRegex(ValueError,"noncanonical"):
            authored.zip1(bytes(after)+add)

    def test_nonzero_label_padding_refused(self):
        self.assertEqual(authored.text_field(b"KEY\0\0"),"KEY")
        with self.assertRaises(ValueError):
            authored.text_field(b"KEY\0Y")

    def test_mixed_graph_page_identity_refused(self):
        mocked = {"schema":"omega015-author-seam-binding-v1","parcel_ids":{"A":3,"B":9},
                  "live_provider_resolved":False,"author_H26_modified":False,
                  "page_sha256":{"A":"0"*64,"B":"1"*64}}
        with self.assertRaisesRegex(ValueError,"stale seam page"):
            authored.seam_members(b"WRONG",b"OTHER",mocked)

    def test_dangling_coordinate_tag_refused(self):
        page = {2:(1,struct.pack("<Hii",0,20,30)),3:(1,struct.pack("<Hb",1,-3))}
        with self.assertRaisesRegex(ValueError,"bad signed"):
            authored.points(page,2)

    def test_preserve_signed_coordinate_tag_and_delta(self):
        page = {2:(2,struct.pack("<Hiihh",1,20,30,-7,5)),3:(1,struct.pack("<Hb",1,-3))}
        self.assertEqual(authored.points(page,2),[(20,30,0),(13,35,-3)])

    def test_iso_dual_endian_canonical(self):
        self.assertEqual(src.dual(bytes.fromhex("0012001212001200")),0x12001200)
        with self.assertRaisesRegex(ValueError,"dual-endian"):
            src.dual(bytes.fromhex("0012001212001300"))

    def test_iso_short_stream_or_out_of_media_refused(self):
        for at,n in ((-1,8),(3,4),(0,5)):
            with self.subTest(at=at,n=n), self.assertRaises(ValueError):
                src.get(io.BytesIO(b"abcd"),at,n,6)

    def test_iso_digest_exact_extent_not_surroundings(self):
        s=b"L"*2048+b"actual"+b"suffix"
        out=src.member_sha(io.BytesIO(s),1,6,len(s))
        self.assertEqual(out,hashlib.sha256(b"actual").hexdigest())


if __name__ == "__main__":
    unittest.main()
