# NEXUS factory: controlled structural compilation only

Run from the standalone tree (Python 3.12, Bash). Independent offline check:

    bash evidence/omega-nexus/factory/check.sh "$PWD"

For a retained standalone transaction use a fresh path and record the printed
scope separately. Use a pinned SHA-256 from the source provider or owner.
Example (© OpenStreetMap contributors, ODbL 1.0; not a road safety source):

    factory() {
      python3.12 -B evidence/omega-nexus/factory/nexus.py "$PWD" "$@" \
        --source evidence/omega-kharkiv/source/Kharkiv.RESTRICTIONS.osm \
        --source-sha256 2eab8e684ef138549baf7552a9964be2779cd010527fca260e5c81dd43e8b809 \
        --city Харків --profile uk --bbox 36.216 50.009 36.231 50.019
    }
    factory build Kharkiv.MAP_LAB_ONLY
    factory verify Kharkiv.MAP_LAB_ONLY --expect-scope 27b3ab8260ac21f9f79aba4bcc4dee6571c3a0d1fe8f3aaa9af40020bf05d2ef

Scope = SHA-256 of canonical UTF-8 JSON of NEXUS.json/components (sorted
keys, compact separators, no ASCII escaping, terminal newline). It includes
source identity, revision, nine resource hashes, detached file identities
and baseline transaction hash. The separate receipt digest also binds the
selected implementation files and configuration. A changed toolchain may
require rebuilding. Neither digest certifies stock execution.

The new entry point wraps the previous transactional compiler in private
staging. It verifies the prior inventory and compares all physical S5 copies
before publication, then publishes atomically without replacing a destination.
Verification audits the supplied MP0, reconstructs the entire directory from
source, checks the supplied scope and compares all file bytes by digest.
Use only this entry point for NEXUS transactions. Earlier research commands
remain unchanged and do not enforce this audit.

Negative tests regenerate two inconsistent route controls separately and
substitute each into a disposable copy. Both are rejected before replay;
their route results do not apply to the structural map. Another test rejects
a wrong requested scope with no output publication. The spatial levels and
junction candidates remain detached; no complete FEA, registration, precise
destination, transport authorization, CID, guidance or media claim. NO_GO.
