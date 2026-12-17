from unittest import TestCase
from total_transaction import PINS, INDEX_SHA, RD, SEARCH, check_address

class AddressAdmission(TestCase):
    def fixtures(self):
        r=dict(source_sha256=PINS['source'],mp0_sha256=PINS['mp0'],cty_sha256='cty',rd_sha256='rd',
               rd_keys=2548,source_segments=39241,index_sha256=INDEX_SHA,physical_s5=40100,native_accepted=False,
               release='NO_GO',crosswalk_sha256='geometry')
        s=dict(cty_sha256='cty',rd_sha256='rd',index_sha256=INDEX_SHA,queries=2548,
               unique_source_segments=39241,native_accepted=False,release='NO_GO',outputs=dict.fromkeys(SEARCH,'sha'))
        files={RD:'rd',**s['outputs']}
        return r,s,files,'cty','geometry',40100

    def test_exact_accepted(self):
        check_address(*self.fixtures())

    def test_mixed_revision_and_activated_resources_fail(self):
        for side,field in ((0,'mp0_sha256'),(1,'rd_sha256'),(1,'cty_sha256'),(0,'crosswalk_sha256'),
                           (1,'native_accepted'),(0,'physical_s5')):
            args=self.fixtures()
            args[side][field]='wrong'
            with self.subTest(field=field),self.assertRaises(ValueError):
                check_address(*args)
        args=self.fixtures()
        args[2][SEARCH[0]]='tampered'
        with self.assertRaises(ValueError):
            check_address(*args)
