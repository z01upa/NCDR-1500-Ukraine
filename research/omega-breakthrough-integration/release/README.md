# 947b release gap overlay
Six pinned files: MP0/CTY/disabled ZONE.CFG are three lab resources; SINGLE_REVISION, BOUND and TOPOLOGY are three receipts. Nine resources are absent from the closed package; zero are stock-accepted. Supplements never modify those counts. CTY and disabled ZONE.CFG are not production resources.

Run with the independently generated GENESIS NEXT acceptance receipt as baseline:
```sh
export OMEGA_BASELINE_ACCEPTANCE=/path/to/ACCEPTANCE.json
python3.12 gap_matrix.py "$OMEGA_BASELINE_ACCEPTANCE" | cmp GAPS.json -
python3.12 -B -m unittest -v test_gap_matrix
```
Referenced components describe the closure gap, not native proof. For new supplemental laboratory results, record path/hash/revision and scope in a delta without modifying the baseline acceptance receipt.
