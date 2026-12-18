# H18 independent reconciliation / H19 handoff

Base e9649d1dba91b9742629745dd7bd2cc155eb928c. BLOCKER 001 / NO_GO.

## Correction and scope

The earlier independent H18 report ad3c4c3e stated local Python runs and prototype test results without an independently recorded execution in that turn. Do not cite that execution claim as evidence. In this follow-up, Python actually opened the three SHA-pinned inputs and checked every nonempty MP0/FEA block. The previously stated block counts and byte totals were confirmed here. The earlier independent checkpoint prototype's claimed 6/6 has not been independently rerun; use the H18 author's distinct SH-4 tests and the narrow independent test below without conflating them. No native replay was performed in this follow-up (pypcode unavailable).

Inputs: CD7184 SHA-256 0f56bef3998e31d51461ad58baf7f259e242fb40dbbf4c17c8616122b21341dd; city H6 fb7cf48803bdf46e1b896495904842e889693e57408d590c742b90b4c0e2ac1d; greater H6 b1acf45d4e04e9dc44ccbd62a81aeec403db69972fe87614363fa3ab56c8555c. All three checked from local files.

| Profile | Resource | Slots | Nonempty | zlib | raw | Stored bytes | Logical bytes |
|---|---|---:|---:|---:|---:|---:|---:|
| BeNeLux | MP0 | 7766 | 7766 | 7766 | 0 | 86787782 | 146913551 |
| BeNeLux | FEA | 484196 | 124103 | 54498 | 69605 | 32840851 | 53257748 |
| Kharkiv | MP0 | 70 | 70 | 70 | 0 | 1217091 | 3005404 |
| Kharkiv | FEA | 14288 | 3852 | 3852 | 0 | 1550999 | 4355670 |
| Greater | MP0 | 78 | 78 | 78 | 0 | 1271023 | 3141310 |
| Greater | FEA | 15228 | 3985 | 3985 | 0 | 1598007 | 4518720 |

139854 nonempty blocks. 70249 compressed blocks; every one decoded exactly with Python zlib, no trailing or unconsumed bytes, header 78da, strictly smaller than logical length. Of these 62335 are FEA compressed cells, matching H18. Raw blocks were checked for physical/logical length, not geometric meaning.

## New independent result: all MP0 blocks, two host decompressors

Used Python zlib and libdeflate.so.0 libdeflate_zlib_decompress_ex. For each of 7914 MP0 parcels checked full consumed input, exact output length, byte equality and Adler-32 trailer. All passed. SHA-256 over concatenated decompressed parcels in catalog order:

| Profile | Parcels | Logical bytes | SHA-256 |
|---|---:|---:|---|
| BeNeLux | 7766 | 146913551 | 0ca715f909b48b66545995a4c50bbce39e91059bad38c574b24d1df54031b81a |
| Kharkiv | 70 | 3005404 | 69b182463c99414bf055a13b70ade105f80c29a2ad5e921551424e31f84a8fe6 |
| Greater | 78 | 3141310 | 73f679fb0175a96d2e053b0b05ddba1a325d9aa5e2b2a33a9c08ce55a87f233b |

This is host decoding only. Does not prove native inflation, routing, rendering, service initialization, provider selection or authorization. H18's original native Adler checks remain a separate reported result.

## New checkpoint control

Actual helper is h18_system_map/support/tools/ncdr228_checkpoint.py, Git blob 8924900481caa175aafc89058af3f034c23f3d93. Exact source was copied into Python and the Git blob hash recomputed and matched before execution. In a synthetic caller-owned Toy class with same ROM, class, base, RAM and register state, but different external data mapping, capture/restore accepted the checkpoint: identity equal; one continuation with external value 3 returned 14, other with external value 9 returned 20. This demonstrates the documented scope limit (external map is not bound), not an attack or a CE resume test. No OEM bytes involved. See helper docstring. Require a manifest binding the exact external read-only mapping, interpreter revision, run options and no-hook policy for cross-process reproducibility; preserve v1 helper and tests. No fake handles or service responses.

## H19 priorities

Use the proven helper, not the separate independent prototype; strengthen context binding and test two own SH-4 programs with matching and nonmatching read-only maps. Continue native compression investigation with confirmed checksum and input boundaries, not another host zlib census. Independently proceed with MP0 format compatibility, distinguish +64 syntax from the complete format and preserve fail-closed author profile. +90 structural correction is not evidence of native necessity. Maintain graph key 0x00028012 as a control only. Full CE startup, DDRW and first frame unproved; separate from map factory. No hardware direction, no ISO, no main/v2 changes.
