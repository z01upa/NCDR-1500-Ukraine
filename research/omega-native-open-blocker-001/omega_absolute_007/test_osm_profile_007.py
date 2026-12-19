import unittest

from osm_profile_007 import project,sha


class PublicSourceTests(unittest.TestCase):
    SOURCE=(b'<osm version="0.6"><bounds minlon="33.1" minlat="47.1" maxlon="33.2" maxlat="47.2"/>'
            b'<node id="1" version="3" user="name" uid="555" changeset="9" lat="47.15" lon="33.15"/></osm>')
    ARGS=["UA-TEST",[331000000,471000000,332000000,472000000]]

    def test_attribution_fields_do_not_remove_identity(self):
        data,config,proof=project(self.SOURCE,sha(self.SOURCE),*self.ARGS)
        self.assertIn(b'id="1" version="3"',data)
        for key in (b'user=',b'uid=',b'changeset='):
            self.assertNotIn(key,data)
        self.assertEqual(config["source_sha256"],sha(data))
        self.assertEqual(proof["osm_objects"]["node"],1)

    def test_refuse_stale_wrong_bbox_and_dtd(self):
        with self.assertRaisesRegex(ValueError,"SHA-256"):
            project(self.SOURCE,b"bad",*self.ARGS)
        with self.assertRaisesRegex(ValueError,"bounds"):
            project(self.SOURCE,sha(self.SOURCE),self.ARGS[0],[330000000,*self.ARGS[1][1:]])
        d=b"<!DOCTYPE osm>"+self.SOURCE
        with self.assertRaisesRegex(ValueError,"DTD"):
            project(d,sha(d),*self.ARGS)
