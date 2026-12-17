# 2010/11 original media: recipe mapping and identity consistency

Run on the unchanged GENESIS inventory and separately extracted read-only reference folders:

    python media_profile.py ORIGINAL-NAVTEQ-MANIFEST.json CD_7183=/path/to/7183 CD_7184=/path/to/7184 CD_7186=/path/to/7186
    python -B -m unittest test_media_profile

This compares the observed nine directory profiles, not a proposed minimum disc. All nine DB trees use 23 basenames: ABC/RD/STT with the area token, 19 types with the area token plus Z, and ZONE.CFG. Even CD_7190 has these types. Its IDIS, LK841, SW, VERSION.TXT profile is explicitly excluded. Never run CONFIG/CREATE_CD: the reader compares text only. Do not copy any OEM files to a new disc.

For each of CE, BNL and SC, the reader checks seven hashes against the supplied manifest: CDROM.TOC, ABC, ZONE.CFG, CONFIG/CREATE_CD, MG1, MG2 and MG3. Static TOC Version stripped of its first two periods after the area label matches the ABC marker at offset 48. The fifth whitespace token of ZONE.CFG is 1820 followed by the disc number. These are consistency checks over three source editions, not an algorithm for assigning IDs, runtime DBVersion or proof that a generated map is recognized.

The active DB copy/rename sequence maps production MG2,3,4 to distributed MG1,2,3; the commented MG1 copy is not active. Do not infer display zoom levels from filename suffix alone. This does not verify production source payloads, other discs' recipes, optical tracks, hardware or rendering. Hashes assume the original manifest is trusted. No release authority.
