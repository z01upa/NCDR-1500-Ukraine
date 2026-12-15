# TITAN: detached Siemens NCDR laboratory compatibility

Two explicitly non-drivable fictional country-profile builds have the same
synthetic 223-byte road geometry but distinct address/RD bytes. Existing
unchanged NaviDB resolved their ASCII names in separate address tests.
In another bounded execution, the coordinate-only navigation worker read
the newly generated RD and CTY and wrote the correct two names for each
revision, with the expected outside-coverage refusal. The country profile
was applied offline; these tests do not establish native locale,
multi-city address handling, actual road access or interchangeability.

The first separately traced coordinate worker keeps raw input coordinates
in its composer and consumes only the selected edge from the transient
projection record. A distinct native success path has been observed
copying projected XY to a caller-owned record in the laboratory. Neither
proof supplies the registered navigation database version or follows
that projected record through public DB CoLocation to SetDestination,
StartRoute and a stock address-triggered route. No guidance or display
result is carried from another map revision.

The synthetic oracle and its tests concern the software acceptance contract,
not the stock ABI or actual navigation. The alternate route-counterexample
test accepts only the author's separately recorded receipt when provided.
Run the standalone tests in this directory:

    python -B -m unittest -v test_projection_oracle

No original binaries, private raw traces, secrets, real itineraries, or
optical image are distributed with this note. No physical release.
