from unittest import TestCase
from policy import qualify


class ConservativeCarPolicy(TestCase):
    def test_explicit_overrides(self):
        self.assertEqual(qualify({'access':'no','motorcar':'yes','oneway':'yes'}),'explicit_forward')
        self.assertEqual(qualify({'motor_vehicle':'yes','oneway':'yes','oneway:motorcar':'-1'}),'explicit_reverse')
        self.assertEqual(qualify({'access':'yes','motorcar':'no'}),'explicit_no')

    def test_ignored_defaults_remain_unresolved(self):
        self.assertEqual(qualify({'highway':'residential','oneway':'no'}),'unresolved_access')
        self.assertEqual(qualify({'motorcar':'yes','junction':'roundabout'}),'unresolved_direction')
        for field in ('motorcar:forward','access:conditional','oneway:motor_vehicle:conditional'):
            self.assertEqual(qualify({'access':'yes','oneway':'no',field:'no'}),'conditional_or_directional_unresolved')
