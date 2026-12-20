"""Units for input-independent author policy and physical L3 readback, no GPU mock."""
import struct
import unittest

from coarse_fea_012 import CLASSES, HEADER, L3, LINE, MASK, SUBTYPE, TILE, extension_rows, group, tile_rows


class ExactStroke:
    @staticmethod
    def canonical_stroke(vertices):
        return tuple(vertices)


RECT = ExactStroke()
GRID = (0,0,20,20,2,2)


def line(a,b,mask=MASK,sub=SUBTYPE,flags=2):
    return (LINE.pack(190,flags,sub,2,*a,mask) + b"\0" + struct.pack(">2i2h",*a,b[0]-a[0],b[1]-a[1]))


def edge(a,b,x,y,cls="primary",rd=1):
    return a,b,(x,0),(y,0),cls,rd


def form(key=200000,terminal_tail=0):
    """Minimal final catalogue fixture; no claim about complete old FEA."""
    b=bytearray(HEADER)
    struct.pack_into(">I",b,88,4)
    struct.pack_into(">10i",b,L3,0,0,19,19,20,20,1,1,190,4)
    struct.pack_into(">4I",b,L3+40,50000,100000,key,500000)
    struct.pack_into(">I",b,L3+72,HEADER)
    end=HEADER+2*TILE.size
    b += TILE.pack(end,0,0) + TILE.pack(end,terminal_tail,0)
    return bytes(b)


class AuthorProfile(unittest.TestCase):
    def test_only_map_major_classes(self):
        rows={(1,1,0):edge(1,2,0,1,cls="service"),
              (2,1,0):edge(3,4,2,3,cls="trunk")}
        self.assertEqual(group(rows,{},set()),(((2,1,0),),))
        self.assertNotIn("trunk_link",CLASSES)

    def test_typed_contiguity(self):
        rows={(1,1,0):edge(1,2,0,1),
              (1,1,1):edge(2,3,1,2)}
        self.assertEqual(group(rows,{2:2},set()),(((1,1,0),(1,1,1)),))

    def test_same_xy_different_node_not_merged(self):
        rows={(1,1,0):edge(1,2,0,1),
              (1,1,1):edge(7,3,1,2)}
        self.assertEqual(group(rows,{2:2},set()),(((1,1,0),),((1,1,1),)))

    def test_scope_or_rd_changes_break_runs(self):
        cases=(
            ((1,1,1),edge(2,3,1,2),{2:3},set()),
            ((1,1,1),edge(2,3,1,2),{2:2},{2}),
            ((1,1,1),edge(2,3,1,2,rd=2),{2:2},set()),
            ((1,1,2),edge(2,3,1,2),{2:2},set()),
            ((1,2,1),edge(2,3,1,2),{2:2},set()),
            ((2,1,1),edge(2,3,1,2),{2:2},set()),
            ((1,1,1),edge(2,3,1,2,cls="trunk"),{2:2},set()),
        )
        for k,v,deg,protected in cases:
            with self.subTest(k=k,v=v,deg=deg,protected=protected):
                self.assertEqual(group({(1,1,0):edge(1,2,0,1),k:v},deg,protected),
                                 (((1,1,0),),(k,)))

    def test_number_bound_does_not_drop_tail(self):
        rows={(1,1,i):edge(i,i+1,i,i+1) for i in range(53)}
        self.assertEqual(list(map(len,group(rows,{n:2 for n in range(1,53)},set()))),[24,24,5])


class PhysicalL3(unittest.TestCase):
    def test_one_record(self):
        raw=line((1,2),(9,3))
        [r]=extension_rows(raw,1,0,RECT,GRID)
        self.assertEqual(r,(((1,2),(9,3)),raw))

    def test_wrong_absolute_owner(self):
        with self.assertRaisesRegex(ValueError,"outside owner"):
            list(extension_rows(line((1,2),(9,3)),1,1,RECT,GRID))

    def test_no_wrap_at_last_grid_cell(self):
        with self.assertRaisesRegex(ValueError,"outside owner"):
            list(extension_rows(line((20,21),(40,31)),1,3,RECT,GRID))

    def test_wrong_bit_or_subtype(self):
        for opts in ({"mask":8},{"mask":3},{"mask":12},{"sub":1024},{"flags":1}):
            with self.subTest(opts=opts),self.assertRaisesRegex(ValueError,"bounded scale"):
                list(extension_rows(line((0,0),(3,1),**opts),1,0,RECT,GRID))

    def test_no_hidden_inter_fragment_bridge(self):
        with self.assertRaisesRegex(ValueError,"inter-stroke bridge"):
            list(extension_rows(line((3,3),(3,3)),1,0,RECT,GRID))

    def test_exact_complete_record_consumption(self):
        with self.assertRaisesRegex(ValueError,"trailing"):
            list(extension_rows(line((2,1),(3,2))+b"e",1,0,RECT,GRID))

    def test_full_terminal_and_key_must_match(self):
        grid,at,rows=tile_rows(form())
        self.assertEqual((grid,at,len(rows)),((0,0,20,20,1,1),HEADER,1))
        with self.assertRaisesRegex(ValueError,"scale key"):
            tile_rows(form(500000))
        with self.assertRaisesRegex(ValueError,"terminal"):
            tile_rows(form(terminal_tail=1))
        changed=bytearray(form())
        changed[1]=1
        with self.assertRaisesRegex(ValueError,"disabled"):
            tile_rows(changed)


if __name__=="__main__":
    unittest.main()

