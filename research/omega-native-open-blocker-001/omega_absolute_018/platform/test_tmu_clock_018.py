"""Clock oracle, malformed evidence controls, and sealed execution receipt."""
import copy
from fractions import Fraction
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import tmu_clock_018 as clock


HERE = Path(__file__).resolve().parent
RECEIPT = HERE / "R2D-TMU-CLOCK-018.json"


class PeriodOracle(unittest.TestCase):
    def test_calculation_uses_ticks_plus_one(self):
        self.assertEqual(clock.period(50624,16,81_000_000),10_000_000)
        self.assertEqual(clock.period(50624,16,60_000_000),13_500_000)
        self.assertEqual(clock.period(37499,16,60_000_000),10_000_000)

    def test_integer_units_are_explicit(self):
        self.assertEqual(clock.period(0,16,60_000_000), Fraction(800,3))
        self.assertEqual(clock.ideal_remaining(37499,16,60_000_000,8_000_000),7499)

    def test_rejects_out_of_range_inputs(self):
        for bad in ((-1,16,60_000_000),(1<<32,16,60_000_000),(0,8,60_000_000),
                    (0,16,0),(True,16,81_000_000),(2,16,81e6)):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                clock.period(*bad)

    def test_frequency_brackets_distinguish_slow_and_nominal(self):
        self.assertEqual(clock.estimate_tick_rate(30000,8_000_000,16),
                         (59_998_000,60_002_000))
        self.assertEqual(clock.estimate_tick_rate(120000,8_000_000,4),
                         (59_999_500,60_000_500))


class WireChecks(unittest.TestCase):
    def test_qtest_numbers_do_not_accept_an_extra_field(self):
        for bad in (["FAIL"],["1","2"],[],["-1"],["0xaG0"]):
            with self.subTest(bad=bad),self.assertRaises(ValueError):
                clock.QTest.number(bad)
        self.assertEqual(clock.QTest.number(["0x80"]),128)
        self.assertEqual(clock.QTest.number(["8000"]),8000)

    def test_partial_capture_refused(self):
        with self.assertRaisesRegex(ValueError,"partial"):
            clock.check_guest(b"\x00"*55,clock.SLOW,0xA0000000)

    def test_history_requires_exact_base(self):
        # A fresh dir is not the expected checkout; the subprocess cannot
        # silently substitute working-tree data.
        import subprocess
        with TemporaryDirectory() as tmp:
            subprocess.run(["git","init","-q",tmp],check=True)
            subprocess.run(["git","-C",tmp,"-c","user.name=Lab","-c","user.email=l@example.invalid",
                            "commit","--allow-empty","-qm","wrong base"],check=True)
            with self.assertRaisesRegex(ValueError,"exact OMEGA 017"):
                clock.scope_from_base(Path(tmp))


class SealedReplay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r=json.loads(RECEIPT.read_bytes())
        cls.q=cls.r["qtest_r2d_shared_register_observations"]
        cls.g=cls.r["runs"]["11.1.4"]["cpus"]["sh7751r"]["executed_guest_controls"]

    def test_receipt_pins_executed_sources(self):
        self.assertEqual(self.r["runner_sha256"],clock.file_sha(clock.__file__))
        self.assertEqual(self.r["authored_program"]["assembly_sha256"],clock.file_sha(clock.ASM))

    def test_candidate_oem_clock_is_not_measured_on_hardware(self):
        evidence=self.r["clock_evidence"]
        self.assertTrue(evidence["timing_only_no_analogue_measurement"])
        self.assertEqual(evidence["R2D_count_at_expected_81MHz_deadline"],13123)
        self.assertEqual(evidence["observed_R2D_underflow_interval_ns"],[13499000,13500000])
        self.assertEqual(evidence["R2D_ordinary_counterfactual_reload_37499_ns"],[9999000,10000000])

    def test_pause_case_is_separate_from_normal_event_delivery(self):
        observed=self.q["channel_pause_resume_and_TCOR_update"]
        stopped=[r["channels"][0]["counter"] for r in observed if r["tstr"]==2]
        self.assertEqual(stopped,[205964,205964])
        self.assertEqual(observed[4]["channels"][0]["counter"],205963)
        self.assertEqual(observed[-3]["channels"][1]["counter"],observed[-2]["channels"][1]["counter"])
        self.assertEqual(observed[-1]["channels"][1]["counter"],41974)

    def test_polling_drops_status_but_both_counters_reload(self):
        p=self.q["polling_UNF"]
        self.assertTrue(p["documented_UNF_independent_of_UNIE"])
        self.assertFalse(p["actual_polling_UNF_set"])
        for i in range(2):
            self.assertGreater(p["observed_after"]["channels"][i]["counter"],
                               p["observed_before"]["channels"][i]["counter"])

    def test_control_reverses_physical_event_order(self):
        self.assertEqual(self.g["normal"]["event_order"],["0x420","0x400"])
        self.assertEqual(self.g["swapped_timing"]["event_order"],["0x400","0x420"])
        for ver, row in self.r["runs"].items():
            for cpu in ("sh7751r","sh7785"):
                c=row["cpus"][cpu]
                self.assertEqual(c["qtest_virtual_clock"],ver=="11.1.4")
                self.assertEqual(c["executed_guest_controls"]["normal"]["registers"],
                                 self.g["normal"]["registers"])

    def test_wrong_candidate_vector_and_ack_refused(self):
        correct=self.g["normal"]["registers"]
        for field,val in (("event_first",0x400),("tcr_after_ack_first",0x120),
                          ("tcnt0_after_8ms_instruction_budget",50000)):
            with self.subTest(field=field):
                bad=dict(correct,**{field:val})
                raw=clock.VM_PACKET.pack(*(bad[k] for k in clock.VM_FIELDS))
                with self.assertRaises(ValueError):
                    clock.check_guest(raw,clock.SLOW,0xA0000000)

    def test_removing_reload_refutes_claim_even_with_a_status_bit(self):
        bad=copy.deepcopy(self.q["reference_reload"]["observed"])
        first=next(i for i,row in enumerate(bad) if clock.wrapped(row,0))
        bad[first]["channels"][0]["counter"]=bad[first-1]["channels"][0]["counter"]
        with self.assertRaisesRegex(ValueError,"actual reload"):
            clock.check_clock(bad,clock.SLOW)

    def test_no_runtime_promotion(self):
        self.assertEqual(self.r["status"],"BLOCKER 001 / NO_GO")
        self.assertFalse(self.r["live_Windows_CE"])
        self.assertFalse(self.r["live_W32A"])
        self.assertFalse(self.r["live_Data_Manager"])
        self.assertEqual(self.r["physical_tests"],0)
        self.assertEqual(self.r["new_gate_credits"],[])


if __name__ == "__main__":
    unittest.main()
