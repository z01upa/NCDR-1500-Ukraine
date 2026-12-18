"""Independent detached numeric-encoding tests; no OEM assets required."""
import random
import unittest

from numeric_author import Mode, Span, candidates, encode, reverse_endpoints


OFF = Span(Mode.DISABLED, 0, 0)


def oracle(data):
    """Decode fields using disjoint chunks and sign extension, independent of writer."""
    if len(data) not in (4, 6):
        raise ValueError("expected numeric-only S8/S9 payload")
    a, b = (data[0] // 4) % 4, data[0] % 4
    start_low = int.from_bytes(data[2:4], "little")
    if len(data) == 4:
        anchor = start_low + ((data[0] // 16) % 4) * 65536
        unsigned = data[1] + (data[0] // 64) * 256
        d = (unsigned + 512) % 1024 - 512
    else:
        anchor = start_low + data[1] * 65536 + ((data[0] // 16) % 4) * 16777216
        unsigned = int.from_bytes(data[4:], "little") + (data[0] // 64) * 65536
        d = (unsigned + 131072) % 262144 - 131072
    endpoints = []
    for mode in (a, b):
        x = anchor
        if mode in (0, 1) and (x + mode) % 2:
            x += 1
        endpoints.append((0, 0) if mode == 3 else (x, x + d))
    return (a, b), tuple(endpoints), anchor, d


class NumericTests(unittest.TestCase):
    def check_payloads(self, a, b):
        result = candidates(a, b)
        self.assertEqual(encode(a, b), result[0])
        self.assertEqual(result, tuple(sorted(result, key=lambda p: (p.section, p.base))))
        self.assertEqual(result, candidates(a, b))
        for payload in result:
            self.assertEqual(oracle(payload.data), (
                (a.mode, b.mode), ((a.start, a.end), (b.start, b.end)), payload.base, payload.delta))
        return result

    def test_literal_vectors(self):
        a = Span(Mode.ANY, 0x12345, 0x12345 - 512)
        b = Span(Mode.ANY, 0x3456789, 0x3456789 + 131071)
        self.assertEqual(encode(a, OFF).data.hex(), "9b004523")
        self.assertEqual(encode(b, OFF).data.hex(), "7b458967ffff")

    def test_all_signed_s8_deltas(self):
        for d in range(-512, 512):
            a = Span(Mode.ANY, 2048, 2048 + d)
            self.assertEqual([p.section for p in self.check_payloads(a, OFF)], [8, 9])

    def test_delta_and_anchor_boundary(self):
        for base, delta, section in ((19000, -513, 9), (19000, 512, 9),
                                     (190000, -131072, 9), (19000, 131071, 9),
                                     (262143, 0, 8), (262144, 0, 9),
                                     (67108863, 0, 9), (262144, 131071, 9)):
            self.assertEqual(self.check_payloads(Span(Mode.ANY, base, base + delta), OFF)[0].section,
                             section)
        # The even selector can nudge the max 18/26-bit anchor by one.
        self.assertEqual(encode(Span(Mode.EVEN, 262144, 262144), OFF).base, 262143)
        self.assertEqual(encode(Span(Mode.EVEN, 67108864, 67108864), OFF).base, 67108863)

    def test_aliases_and_reversed_endpoints(self):
        a = Span(Mode.ODD, 97, 95)
        pairs = self.check_payloads(a, OFF)
        self.assertEqual([(p.section, p.base) for p in pairs], [(8, 96), (8, 97), (9, 96), (9, 97)])
        self.assertEqual(encode(a, OFF, section=9), pairs[2])
        a = Span(Mode.ANY, 900, 388)
        self.assertEqual(encode(a, OFF).section, 8)
        self.assertEqual(encode(reverse_endpoints(a), OFF).section, 9)
        with self.assertRaisesRegex(ValueError, "no exact"):
            encode(reverse_endpoints(Span(Mode.ANY, 150000, 18928)), OFF)

    def test_positives_reproduced_with_full_forward_oracle(self):
        rng = random.Random(250601)
        for _ in range(400):
            h = rng.randrange(1024, 250000)
            d = 2 * rng.randrange(-450, 450)
            ma, mb = rng.choice(list(Mode)), rng.choice(list(Mode)[:3])
            def side(m):
                if m == Mode.DISABLED:
                    return OFF
                n = h + int(m != Mode.ANY and h % 2 != int(m))
                return Span(m, n, n + d)
            self.check_payloads(side(ma), side(mb))

    def test_refuse_to_repair_or_guess(self):
        for bad in (lambda: Span(Mode.EVEN, 101, 110), lambda: Span(Mode.EVEN, 100, 111),
                    lambda: Span(Mode.ODD, True, 13), lambda: Span(0, 100, 110),
                    lambda: Span(Mode.ANY, 6, -1), lambda: Span(Mode.DISABLED, 7, 7),
                    lambda: encode(OFF, OFF),
                    lambda: encode(Span(Mode.EVEN, 10, 14), Span(Mode.ODD, 11, 17)),
                    lambda: encode(Span(Mode.EVEN, 10, 14), Span(Mode.ODD, 13, 17)),
                    lambda: encode(Span(Mode.ANY, 262144, 262144), OFF, section=8),
                    lambda: encode(Span(Mode.ANY, 300000, 431072), OFF),
                    lambda: encode(Span(Mode.ANY, 67108864, 67108864), OFF)):
            with self.assertRaises(ValueError):
                bad()


if __name__ == "__main__":
    unittest.main()
