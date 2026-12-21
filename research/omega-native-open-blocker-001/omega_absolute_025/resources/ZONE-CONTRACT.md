# ZONE.CFG: confirmed ordinary declarations, blocked authoring

A fresh, read-only pass against the lawful original BeNeLux media (full-media SHA-256 in [ZONE-REPLAY.json](ZONE-REPLAY.json)) reproduced the OMEGA 022 receipt exactly. The original 78-byte file has content SHA-256 `f358dd0d4f46498eec3cafed331e861430273cfb1be906b67663f6a9421fb9de`. The two disc filename namespaces agree on the ten ordinary resource declarations for **ABC, CTY, CT, CL, RD, RT, RL, IL, IOF and PDX**. The actual declaration/normal-file match was re-run, not inferred from a filename. ABC is a separate dependency, not another name for ZONE.CFG and not a thirteenth target role.

This checks the subset of ordinary name-selection semantics on **that edition**, not all field values, defaults, valid combinations or applicability to any author region. It gives no evidence that leaving ZONE.CFG out, generating placeholder values or copying the original edition identity is valid. A file listing, byte-identical decoding and a successful search on our diagnostic SQLite are all insufficient to advance that finding.

**Generator withheld.** Necessary next evidence: independently documented author contract for remaining fields and the profile/mode in which they are required; authenticated-by-provenance original, permitted live clean open using stock provider; controlled presence/absence observations on qualified materials through normal paths, with positive/negative comparison and repeat. No modifications to OEM protections, no on-road trial. No new declaration roles, OEM registration, ISO or release gate.

Reproduce on the exact O23 checkout using historical O20 checkout and privately held original:

~~~sh
python3 -B "$O23/../omega_absolute_022/resources/zone_recheck_022.py" "$REPO" "$HIST/r20" "$BENELUX" | cmp - ZONE-REPLAY.json
~~~
