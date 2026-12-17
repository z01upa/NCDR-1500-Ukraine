from explicit import bodies, verify, Entry, Implicit
import unittest

class Explicit(unittest.TestCase):
    def setUp(self):
        self.plan = [(Entry(1, 7, b'abc'), Entry(2, 8, b'def')), Implicit(0x8002),
                     (Entry(1, 8, b'ghi'), Entry(0, 9, b'jkl'))]
        self.args = self.plan, [(b'A', b''), (b'B', b'ROAD'), (b'C'*35,b'EXTRALONGSUFFIX')], lambda i,k: k in (7,8,9)
    def test_emission(self):
        io, il = bodies(*self.args)
        self.assertEqual(io, bytes.fromhex('5e0000000200 000000000280 a90000000200'))
        self.assertEqual(il[11:18], b'B ROAD\0')
        self.assertEqual(il[29:75], b'C'*35+b' EXTRALONG\0')
        verify(io,il,*self.args)
        self.assertEqual((io,il), bodies(*self.args))
    def test_mutations(self):
        io, il = bodies(*self.args)
        for i in range(len(io)+len(il)):
            changed = bytearray(io+il)
            changed[i] ^= 1
            with self.assertRaises(ValueError):
                verify(changed[:len(io)],changed[len(io):],*self.args)
    def test_no_defaults(self):
        with self.assertRaises(ValueError):
            bodies(*self.args[:2], lambda i,k: None)
        self.plan[1] = None
        with self.assertRaises(ValueError):
            bodies(*self.args)
