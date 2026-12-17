from hashlib import sha256
import json
import struct
import unittest
from catalog_bridge import bind,canon

class Bridge(unittest.TestCase):
    def test_preserves_claim_identity_rejects_wrong_key_revisions(self):
        rd=bytearray(154)
        struct.pack_into('<HII',rd,84,4,1,154)
        rd[118:123]=b'ALPHA'
        mp=b'fixture'
        rec=[[1,0,2,3,1,[0,0],[0,1],[[0,1,[False,0],[False,1]]]]]
        summary=dict(mp0_sha256=sha256(mp).hexdigest(),logical_edges=1,
                     schema='mp0-physical-crosswalk-v1',records_sha256=sha256(canon(rec)).hexdigest(),
                     source_sha256='f'*64)
        crosswalk=canon(dict(records=rec,summary=summary))
        index=canon({'index':{'ALPHA':[0,0,{'Label':[[1,0,12]]}]}})
        pin=lambda *args:dict(zip(('rd','index','mp0','crosswalk'),[sha256(v).hexdigest() for v in args]))
        inputs=(rd,index,mp,crosswalk)
        result,rows=bind(*inputs,pin(*inputs))
        self.assertEqual(result['prior_street_claims'],1)
        self.assertEqual(rows[0][1][0][-1],rec[0][-1])
        with self.assertRaisesRegex(ValueError,'revision'):
            bind(rd,index,mp+b'x',crosswalk,pin(*inputs))
        alt=canon({'index':{'ALPHA':[0,0,{'Label':[[1,1,12]]}]}})
        with self.assertRaisesRegex(ValueError,'missing prior'):
            bind(rd,alt,mp,crosswalk,pin(rd,alt,mp,crosswalk))
