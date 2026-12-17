# Three original RD/CTY pairs: count and on-disk linkage

Read on the owner's Mac using the existing independent, bounded ZIP1 reader.
Only SHA-256 and aggregate counts are provided. No original files or strings
are included. The three corpora are expanded files, not authenticated optical
images or a record of live registration.

- All **2,533,753** kind-4 RD records fit the 60-byte stride. All **141,729**
  CTY records fit the 178-byte logical stride. In each CTY, physical (logical
  payload) record +0 equals its zero-based ordinal.
- Every RD **on-disk record +0** is a matching local CTY ordinal. The
  archived SW native witness (BLACKBOX location/RD.json, ordinary detached
  reader 0x00FFE410) maps RD ordinal 116291, disk +0 = 23064, to its output
  record **+4** = 23064. Do not use RD disk +4 as city ID: its nonzero
  words never matched CTY in these three sources.
- Only RD ordinal zero carries city zero in each corpus. Its record is
  not wholly zero. These observations do not establish sentinel semantics,
  a supported writable profile, live DBVersion, or routing.

```sh
set -o pipefail
PYTHONPATH="$NCDR_READER_CHECKOUT" python3 -B stock_address_census.py "$LOCAL_NCDR_ORIGINALS" | cmp STOCK_ADDRESS_CENSUS.json -
sha256sum -c SHA256SUMS
```

The first command was reproduced byte-identically on the owner's Mac. Failure
to read either file or decompress all CTY blocks aborts rather than returning a
successful report. Foreign pairs are not accepted as same-revision evidence.
