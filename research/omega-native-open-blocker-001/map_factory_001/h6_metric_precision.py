"""Cross-check scalar S5 candidates on the frozen H6 author wire control.

Changing the projection or rounding is not tested here. Independently evaluate
the same formula using fixed Decimal arithmetic (no binary math lib for the
reference). Neither the H6 data nor any S5 field is changed.
"""
import argparse
from decimal import Decimal, localcontext
from functools import cache
from io import BytesIO
import json
from math import cos, hypot, pi
from pathlib import Path
from zipfile import ZipFile

from h26_metric_preflight import READER, get_reader, graph, need, sha, straight_model
from h6_wire_metric_control import H6_MP0, H6_ZIP, MEMBER


def compare(path, reader):
    archived = path.read_bytes()
    need(sha(archived) == H6_ZIP, "wrong H6 zip")
    with ZipFile(BytesIO(archived)) as z:
        mp0 = z.read(MEMBER)
    need(sha(mp0) == H6_MP0, "wrong H6 MP0 member")
    _, samples, _ = graph(mp0, reader)

    with localcontext() as ctx:
        ctx.prec = 65
        # Explicitly independent trigonometry: here |latitude| <= pi/2;
        # the first omitted Taylor term after 40 is < 5e-107 at pi/2.
        r = Decimal("3.141592653589793238462643383279502884197169399375105820974944592307816406286") / 18000000
        a = Decimal(6378137)
        b = Decimal("6356752.3")
        b2 = b * b
        inv_unit = Decimal(3937) / 1200
        rad = pi / 18000000

        @cache
        def latitude_metric(mid):
            theta = r*mid
            theta2 = theta*theta
            term = Decimal(1)
            value = term
            for k in range(1, 41):
                term *= -theta2 / (2*k*(2*k-1))
                value += term
            return (a*value)**2

        n, different = 0, 0
        min_margin, max_error = Decimal(1), Decimal(0)
        closest = None
        for parcel, (_, block) in enumerate(samples):
            for edge, row in enumerate(block["edges"]):
                points = [(block["secondary"] if ext else block["coordinates"])[i]
                          for ext, i in row["ends"]]
                (x0, y0), (x1, y1) = points
                dx, dy = abs(x1-x0), abs(y1-y0)
                mid = (y0 + y1)//2
                decimal_value = (latitude_metric(mid)*dx**2 + b2*dy**2).sqrt()*r*inv_unit
                double_value = hypot(dx*cos(mid*rad)*6378137.0, dy*6356752.3)*rad*(3937/1200)
                different += int(decimal_value + Decimal("0.5")) != straight_model(*points)
                n += 1
                gap_to_half = abs(decimal_value - (int(decimal_value) + Decimal("0.5")))
                max_error = max(max_error, abs(Decimal(double_value)-decimal_value))
                if gap_to_half < min_margin:
                    min_margin, closest = gap_to_half, [parcel, edge]

        need(n == 116050 and not different, "unexpected fit precision or H6 wire count")
        return dict(schema="map-factory-h6-precision-audit-v1", release="NO_GO",
                    archive_sha256=H6_ZIP, mp0_sha256=H6_MP0,
                    reference="Decimal(65 digits), explicit Taylor cosine and Decimal square root",
                    physical_s5=n, rounded_disagreements=different,
                    max_binary_vs_decimal_residual_units=f"{max_error:.12e}",
                    closest_to_half_integer_units=f"{min_margin:.12e}",
                    closest_physical=closest, distinct_latitude_midpoints=latitude_metric.cache_info().currsize,
                    h26_used=False, native_accepted=False, mp0_emitted=False)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("archive", type=Path)
    p.add_argument("--reader", type=Path, default=READER)
    a = p.parse_args()
    print(json.dumps(compare(a.archive, get_reader(a.reader)), indent=2, sort_keys=True))
