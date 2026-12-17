from hashlib import sha256
import struct
from unittest import TestCase, mock
import address_blocker as audit

class TestAudit(TestCase):
    def test_pin_requires_both_exact_inputs(self):
        names=b'{"cases":[{"name":"KOSMICHNA","road_id":809}]}'
        blob=b"synthetic modal MP0"
        with mock.patch.multiple(audit, MP0=sha256(blob).hexdigest(), NAMES=sha256(names).hexdigest()), mock.patch.object(audit, "parts") as parts:
            for data, receipt in ((blob+b"x",names),(blob,names+b"x")):
                with self.assertRaisesRegex(ValueError, "pinned evidence"):
                    audit.audit(data,receipt)
            parts.assert_not_called()

    def test_contradictory_s8_count_fails_closed(self):
        names=b'{"cases":[{"name":"KOSMICHNA","road_id":809}]}'
        blob=b"synthetic modal MP0"
        rows=[bytearray(46) for _ in range(98)]
        for raw,n in zip(rows,(55_569,55_569)):
            struct.pack_into("<H",raw,22,n)
        inputs=((0,)*6,)*98
        with mock.patch.multiple(audit, MP0=sha256(blob).hexdigest(), NAMES=sha256(names).hexdigest()), mock.patch.object(audit,"parts",return_value=(None,inputs,None,rows)), mock.patch.object(audit,"inflate",side_effect=lambda raw, _: raw):
            self.assertEqual(audit.audit(blob, names)["s8"], 0)
            struct.pack_into("<H",rows[0],34,1)
            with self.assertRaisesRegex(ValueError,"inventory contradicted"):
                audit.audit(blob,names)
