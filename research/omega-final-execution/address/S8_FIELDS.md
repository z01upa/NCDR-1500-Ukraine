# MP0 S8: second-word correlations (analytical only, NO_GO)

From the project root with ncdr_mac.native_container available:

    PYTHONPATH=. python3 -m unittest discover -s PATH_TO_THIS_DIR -p test_s8_fields.py
    PYTHONPATH=. python3 PATH_TO_THIS_DIR/s8_fields.py EUZ.MP0 BNLZ.MP0 CEZ.MP0 SCZ.MP0

Use the four owner-provided input hashes listed in S8_FIELDS.json, in order. Zero counters are omitted. No OEM bytes are distributed here. The check reads the original S8 section at directory slot 8 (11-byte <HBII rows); its extent must terminate at slot 9. It does not validate the RD target, resource registration or stock search.

New hypothesis, developed on BNLZ/EUZ samples and checked against CEZ/SCZ as well: split the last little-endian u32 W into A=W[1:0], B=W[3:2], opaque W[5:4], H=W[31:16] and candidate signed delta D=sign10((W[7:6]<<8)|W[15:8]). Across 10,257,868 records:

* Group by (physical parcel, first u16, first u32) ignoring the flag byte. All 2,770,225 two-row groups exhibit complementary masks: one row A=3 and B!=3, one B=3 and A!=3. No larger groups observed.
* In 8,163,370 rows with exactly one selector 3 and the other 0 or 1, that other selector equals H modulo 2 and D is even. All 335,906 odd D cases include a selector 2.
* H+D is in 1..65535 throughout. Using only the signed byte W[15:8] instead gives 5,532 nonpositive candidates. These bounds discriminate the two proposals but do not prove semantics. W[5:4] is nonzero once in BNLZ; do not clear these bits.
* Street side, house numbers, interpolation, field units, and OEM handling remain unproven. No writer, no activation and no release criterion implied. Next discriminator: match independently known numbered ranges and both orientations to the stock address consumer before using this model.
