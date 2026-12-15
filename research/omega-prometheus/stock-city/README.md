# Stock CL-to-RT-to-RL range census

Read-only file evidence from three locally held, expanded original map sets.
Only structural counts and SHA-256 digests were exported.

The four observed shapes are CT type 20 with 14-byte rows, CL type 19 with
44-byte rows, RL type 21 with 61-byte rows, and RT type 22 with zero in the
header count (not zero trees). For all 137,319 CL rows, on-disk CL+40 is a
relative offset from RT logical byte 94. The 133,500 distinct targets each
have a 12-byte header, parsed as three little-endian uint32 values. The first
two define an inclusive RL range; the third gives the number of 14-byte RT
trie rows. All target extents end at the next target or EOF. Distinct targets
have nonoverlapping RL ranges covering all 5,903,971 rows with no gaps.
Repeated pointers are present. CL+0 is not its physical row ordinal.
Neither duplicate-pointer semantics nor native registration is inferred.

```sh
set -o pipefail
PYTHONPATH="$NCDR_READER_CHECKOUT" python3 -B stock_city_ranges.py "$LOCAL_NCDR_ORIGINALS" | cmp STOCK_CITY_RANGES.json -
```
