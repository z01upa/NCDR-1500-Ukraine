"""Host-side controls exercise the test oracle; not a VM result."""
import unittest
import linux_r2d_file_015 as m


def text(rows):
    parts = [b"O15:K Linux 5.15.18 sh4\n"]
    for x in rows:
        if x[0] == "S":
            parts.append(f"O15:S {x[1]} {x[2] & 0xffffffff:08x}\n".encode())
        else:
            parts.append((f"O15:W {x[1]} {x[2] & 0xffffffff:08x} "
                          f"{x[3] & 0xffffffff:08x} {x[4].hex()}\n").encode())
    return b"".join(parts)


class FileLifecycleOracleTest(unittest.TestCase):
    def setUp(self):
        self.file=m.asset_bytes()
        self.rows=m.expected_observations(self.file)

    def test_blueprint_order_lengths_and_bytes(self):
        self.assertEqual(m.parse_transcript(text(self.rows),self.file),self.rows)
        keys={x[1]:x for x in self.rows}
        self.assertEqual(keys["full"],("W","full",0,6663,self.file))
        self.assertEqual(keys["child_boundary"][4],self.file[4090:4114])
        self.assertEqual(keys["child_private_byte"][2],109)
        self.assertEqual(keys["parent_private_byte"][2],35)

    def test_exact_scoped_wrong_byte(self):
        changed=m.asset_bytes(True)
        self.assertEqual(len(changed),6663)
        self.assertEqual([i for i,(a,b) in enumerate(zip(changed,self.file)) if a!=b],[4096])
        neg=m.expected_observations(changed)
        self.assertEqual(m.negative_changes(self.rows,neg),
                         {"child_boundary":[6],"full":[4096]})
        with self.assertRaisesRegex(ValueError,"disagree"):
            m.parse_transcript(text(neg),self.file)

    def test_accidental_no_intervention_rejected(self):
        with self.assertRaisesRegex(ValueError,"outside expected"):
            m.negative_changes(self.rows,self.rows)

    def test_misordered_read_rejected(self):
        rr=self.rows.copy()
        rr[1],rr[2]=rr[2],rr[1]
        with self.assertRaisesRegex(ValueError,"disagree"):
            m.parse_transcript(text(rr),self.file)

    def test_length_error_rejected(self):
        rr=self.rows.copy()
        rr[1]=(*rr[1][:4],rr[1][4][:-1])
        with self.assertRaisesRegex(ValueError,"length differ"):
            m.parse_transcript(text(rr),self.file)

    def test_pretend_boot_rejected(self):
        serial=text(self.rows).split(b"\n",1)[1]
        with self.assertRaisesRegex(ValueError,"Linux uname"):
            m.parse_transcript(serial,self.file)
        with self.assertRaisesRegex(ValueError,"Linux uname"):
            m.parse_transcript(text(self.rows)+b"Kernel panic",self.file)

    def test_unfinished_trace_rejected(self):
        with self.assertRaisesRegex(ValueError,"disagree"):
            m.parse_transcript(text(self.rows[:-1]),self.file)

    def test_no_error_payloads_and_closed_errno(self):
        states={x[1]:x for x in self.rows}
        self.assertEqual(states["closed_before_reopen"][3:],(-9,b""))
        self.assertEqual(states["closed_after_reopen"][3:],(-9,b""))
        self.assertEqual(states["full_eof"][3:],(0,b""))
        self.assertEqual(states["missing_file"][2],-2)

    def test_independent_newc_reader(self):
        z=m.cpio_newc(b"synthetic-init",self.file)
        rows={}
        off=0
        while off<len(z):
            self.assertEqual(z[off:off+6],b"070701")
            md=[int(z[i:i+8],16) for i in range(off+6,off+110,8)]
            mode,size,rmajor,rminor,n=md[1],md[6],md[9],md[10],md[11]
            start=off+110
            self.assertEqual(z[start+n-1],0)
            name=z[start:start+n-1].decode("ascii")
            d=(start+n+3)//4*4
            rows[name]=(mode,rmajor,rminor,z[d:d+size])
            off=(d+size+3)//4*4
        self.assertEqual(list(rows),[".","dev","dev/console","init","fixture.bin","TRAILER!!!"])
        self.assertEqual(rows["dev/console"],(0o20600,5,1,b""))
        self.assertEqual(rows["init"],(0o100755,0,0,b"synthetic-init"))
        self.assertEqual(rows["fixture.bin"],(0o100444,0,0,self.file))
        self.assertEqual(rows["TRAILER!!!"],(0,0,0,b""))
