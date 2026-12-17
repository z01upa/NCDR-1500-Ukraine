from unittest import TestCase
from observe import review, shape_digest


class ObserveTest(TestCase):
    def setUp(self):
        self.shapes = {'a':[(0,0),(0,6),(0,15)], 'b':[(0,0),(12,0)]}
        self.pins = dict(query_pin='1'*64, mp0_pin='2'*64, shape_pin=shape_digest(self.shapes), tolerance_m=0.5)
        self.captures = [
            dict(phase=phase, query_sha256='1'*64, mp0_sha256='2'*64,
                 shapes_sha256=self.pins['shape_pin'], recording_sha256=key*64,
                 control='stationary-stock', reconstructed=False, road_position_m=(0.2,7))
            for key,phase in [('c','open'),('d','reopen')]
        ]

    def check(self):
        return review(self.shapes,self.captures,**self.pins)

    def test_repeat_unique(self):
        self.assertEqual(self.check(),('MANUAL_REVIEW_ONLY; NO_GO','a'))

    def test_ambiguous_and_unstable(self):
        for pos,status in [((0.2,0.2),'UNRESOLVED'),((9,9),'UNRESOLVED'),((4,0),'UNSTABLE'),((0,13),'UNSTABLE')]:
            self.captures[1]['road_position_m'] = pos
            with self.subTest(pos=pos):
                self.assertEqual(self.check(),(status,None))

    def test_reject_replay_changed_pins_and_reconstruction(self):
        for key,val in [('query_sha256','f'*64),('mp0_sha256','f'*64),('shapes_sha256','f'*64),
                        ('recording_sha256','c'*64),('reconstructed',True),('road_position_m',(float('nan'),0))]:
            with self.subTest(key=key):
                old = self.captures[1][key]
                self.captures[1][key] = val
                with self.assertRaises(ValueError):
                    self.check()
                self.captures[1][key] = old
        self.shapes['a'][1]=(0,8)
        with self.assertRaisesRegex(ValueError,'precommitted'):
            self.check()
