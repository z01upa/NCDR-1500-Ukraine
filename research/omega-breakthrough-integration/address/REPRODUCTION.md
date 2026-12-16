# Detached address readback for 947b2d1b

The four name resources are detached ZIP1 shards, not four monolithic files.
The existing lookup verifier independently decodes every shard and checks names,
ordinals and its resource hashes. The rebind compiles detached RD/CTY in
the same shard order from the pinned physical binding ledger and checks
semantics against the readback. The two independently prepared lookup trees
produce identical reports and all 22 RD/CTY blobs match Projection947b.

Use the existing `evidence/omega-single-revision/address/rebind.py` with:
1. kharkiv-complete workspace root (baseline 06662, receipt, source bounds, ledger)
2. candidate 947b file
3. migrated physical binding ledger
4. independently prepared City or Repeat detached address tree
5. SHARDS.json
6. ncdr_mac/zip1.py
7. a new output directory

The PYTHONPATH needs the factory tree, dependencies/historical, partial and
multipage address modules, lookup module, and the evidence folders for
omega-completion/runtime, omega-rd-cty/writer, omega-unification/runtime,
omega-followup/resource-consistency, omega-kharkiv/address and omega-atlas/factory.
Compare reports to ADDRESS.json and recursively compare both output directories.

No S8 entries exist in 947b. IOF/IL must not be guessed. Per-shard CT/CL/RT/RL,
RD and CTY are **not** evidence of native search or consolidated disc resources.
Do not add them at paths that allow OEM activation.
