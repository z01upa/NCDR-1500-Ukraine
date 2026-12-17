# Exact-head control for residual 61 (NO_GO)

Place this directory adjacent to the factory directory under
research/omega-armageddon. Run python3 -I -S -B test_residual.py, or
python3 -I -S -B residual.py SOURCE CENSUS.json to rerun the aggregate.
The stock census filename refers to the author-only BNLZ verifier report;
reference checksum is 38b1d7be4d36c2865801843d7b03ea481ba4c2b7cabf115305f9ec81d3596e1a.

The positive control is one in-memory synthetic parcel, with two actual
S4 heads at the same quantized point and one local S5 record keyed to
both heads. The field value 1 is the synthetic sentinel and does not
represent a source distance or the stock length mapping. The independent
parcel reader confirms incidence; the city verifier must still reject it.
Negative controls reject a same-slot collapse, zero synthetic word and a
source pair that is not part of the equal-XY problem.

The aggregate separates true source degeneracy from positive sub-metre
distance using original decimal coordinates and midpoint WGS84 metric.
It writes no source rows, coordinates, OEM bytes, or city map. None of the
61 omissions is enabled. A native, correctly scaled transport metric and a
positive stationary control remain prerequisites.

Geometry compiler software stage: 396/457 recovered in detached MP0
`baf288f7…`. Canonical `947b2d1b` is not replaced. A second stock sample
is available via `heldout_stock.py`; the observed opaque S5 words are
not assumed to be metric. See `../release/RESIDUAL-ROLE-PROOF.json` for
component/dead-end decomposition and role chains. No native gain is claimed.
