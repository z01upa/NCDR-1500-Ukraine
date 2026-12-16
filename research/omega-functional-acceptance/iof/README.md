# Explicit IL label construction from RD and TYP (stock structural proof)

TYP is a paged zip1 resource. Its decoded extent is 94 + 54 times u32 count at +86; each row's suffix bytes begin at +13 and end at the first NUL. Read the selected target RD row (60 bytes): its stem begins +24, and bits 8..23 of LE u32 at +4 are the direct TYP row ordinal. Join stem, ASCII space and nonempty suffix; omit the space when suffix is empty. Limit the result to 45 **bytes** before the IL record's NUL. No normalization or reversal is performed.

Against original BNLZ, CEZ and SCZ the unbounded formula agrees on 2,666,116 of 2,667,163 records; all 1,047 remaining CEZ labels are exact 45-byte prefixes of expected composition (length 46..57). The bounded formula matches the complete sample. Adjacent type indices, plain stem and omission of the cap are negative controls. This is not a rule for selecting directed IL targets, expanding implicit lists, manufacturing road types, or demonstrating native search.

Set PYTHONPATH to project root, then run `python3 -B typ.py "$BNL_DB" "$CE_DB" "$SC_DB"` and `python3 -B -m unittest -v` from this directory. The report contains counts and pinned hashes, not original labels.
