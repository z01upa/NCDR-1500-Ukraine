"""Host tests of the ordinary Linux scheduler witness, not OEM acceptance."""
import json
from pathlib import Path
import unittest

import linux_r2d_threads_016 as fixture


def corpus(wrong=False):
    """Format a standalone parser control, not a substitute for real UART."""
    rows = [
        ("I", [1,1,1,1 if wrong else -1,-11]),
        ("T", [0,31,31,31,31,1,1,4,1,0,0,0]),
        ("T", [1,53,53,53,53,1,1,0,1,0,0,0]),
        ("S", [1,1,1,1]),
        ("F", [0,0,0,1,1,97,141,999,999]),
        ("F", [1,1,-110 if wrong else 0,0 if wrong else 1,1,98,142,999,999]),
        ("F", [2,0,0,1,1,99,143,999,999]),
        ("DONE", [1]),
    ]
    return b"O16:K Linux 5.15.18 sh4a\r\n" + b"".join(
        ("O16:"+tag+" "+" ".join(f"{v & 0xffffffff:08x}" for v in cells)+"\r\n").encode()
        for tag,cells in rows)


def update_cell(trace, prefix, index, value):
    lines = trace.splitlines()
    matching = next(i for i,line in enumerate(lines) if line.startswith(prefix))
    cells = lines[matching].split(b" ")
    cells[index+1] = f"{value & 0xffffffff:08x}".encode()
    lines[matching] = b" ".join(cells)
    return b"\n".join(lines)+b"\n"


class ThreadEvidence(unittest.TestCase):
    def test_round_results(self):
        good = fixture.oracle(corpus(), False)
        bad = fixture.oracle(corpus(True), True)
        self.assertEqual([r["waiting_role"] for r in good["futex_rounds"]],[0,1,0])
        self.assertEqual(fixture.negative_delta(good,bad),
                         {"wait_result":[0,-110],"wake_result":[1,0]})

    def test_stale_case_cannot_pass(self):
        for raw, wrong in ((corpus(True),False),(corpus(),True)):
            with self.assertRaisesRegex(ValueError,"unexpected start"):
                fixture.oracle(raw,wrong)

    def test_aliasing_tasks_rejected(self):
        alias = corpus().replace(b"00000035", b"0000001f")
        with self.assertRaisesRegex(ValueError,"peer progress"):
            fixture.oracle(alias,False)

    def test_kernel_and_userspace_identity_must_match(self):
        bad = update_cell(corpus(), b"O16:T 00000000", 4, 72)
        with self.assertRaisesRegex(ValueError,"identity mismatch"):
            fixture.oracle(bad,False)

    def test_clear_child_tid_required(self):
        bad = update_cell(corpus(), b"O16:T 00000000", 10, 31)
        with self.assertRaisesRegex(ValueError,"worker lifecycle"):
            fixture.oracle(bad,False)

    def test_no_involuntary_switch_is_insufficient(self):
        bad = update_cell(corpus(), b"O16:T 00000000", 7, 0)
        with self.assertRaisesRegex(ValueError,"displacement witness"):
            fixture.oracle(bad,False)

    def test_wrong_channel_not_woken_in_first_round(self):
        bad = update_cell(corpus(True), b"O16:F 00000000", 3, 0)
        with self.assertRaisesRegex(ValueError,"round 0"):
            fixture.oracle(bad,True)

    def test_switch_during_wait_is_required(self):
        bad = update_cell(corpus(),b"O16:F 00000002",4,0)
        with self.assertRaisesRegex(ValueError,"round 2"):
            fixture.oracle(bad,False)

    def test_short_duplicate_and_panic_rejected(self):
        good = corpus()
        for bad in (good[:-16],good+good,good+b"Kernel panic\n"):
            with self.assertRaises(ValueError):
                fixture.oracle(bad,False)

    def test_disassembly_window_requires_plain_instructions(self):
        enc = [b"004000e0 <spin_phase>:"]
        enc += [f" {0x4000e0+2*i:x}:\t09 00       \tnop\t".encode() for i in range(44)]
        text=b"\n".join(enc)+b"\n"
        self.assertEqual(fixture.no_yield_instructions(text)["instructions"],44)
        with self.assertRaisesRegex(ValueError,"nonordinary"):
            fixture.no_yield_instructions(text.replace(b"nop",b"trapa",1))
        with self.assertRaisesRegex(ValueError,"branch left"):
            fixture.no_yield_instructions(text.replace(b"nop\t",b"bra\t401000 <elsewhere>",1))

    def test_published_source_receipt_scope_and_digest(self):
        result = json.loads((Path(__file__).parent/"LINUX-R2D-THREADS-016.json").read_text())
        self.assertEqual(result["release"],fixture.RELEASE)
        self.assertEqual(result["gates_promoted"],[])
        self.assertFalse(result["live_ce_run"])
        self.assertFalse(result["live_w32a"])
        self.assertEqual(result["system_readiness"]["oem_kernel_exception_cause"],"unresolved")
        for name, digest in result["source_sha256"].items():
            self.assertEqual(fixture.file_sha(Path(__file__).parent/name),digest)


if __name__ == "__main__":
    unittest.main()
