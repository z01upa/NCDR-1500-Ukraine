# NEXUS S5 replica compiler — laboratory only, NO_GO

Run from the portable package root (Python 3.12):

    export PYTHONPATH=.:evidence/omega-final/transport
    python3.12 -B evidence/omega-nexus/transport/replay.py evidence
    python3.12 -B evidence/omega-nexus/transport/replicas.py path/to/fixture.mp0lab

The first command reproduces CHECK.json. The second exits nonzero on any
inconsistent replica. No firmware or proprietary resource is needed.
For embedding, import replicas from this directory. audit(blob) returns a
JSON-ready inventory receipt or raises ValueError. compile_lengths(blob,
expected_sha256, plan) takes a non-empty dictionary from ascending node-key
pairs to raw positive lab integers (1..65535), returning bytes only after
input and output reconciliation. Keys are parcel ordinal times 4096 plus
local head index, not route requests. Both copies are discovered from the
file, never selected by a caller. The same ordered primary endpoints,
flags except the two local/external bits, opaque bytes, and length must
agree. Continuations are not owners. The profile rejects ambiguous primary
coordinates and parallel edges rather than guessing topology. This is not a
general restriction on stock discs. The previous reader checks incidence;
this check does not validate all header fields or geographic contents.

The prior three-crossing positive is reproduced byte for byte, and both
previous FILE_EXACT false positives are reconstructed in memory by hash
and rejected as conflicting lengths. Additional sweeps mutate every
operand in separate lab fixtures and verify each physical copy (synthetic
increment, not recalibration). Counts describe distinct fixtures, not new
coverage. Rejecting stale copies closes a writer gap but does not certify
units, direction, turn restrictions, access, cost, address, guidance or
driving safety. No native execution or cross-revision route claim here.
