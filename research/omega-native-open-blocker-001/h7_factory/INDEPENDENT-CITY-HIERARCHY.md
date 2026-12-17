# 001-H7 independent city hierarchy controls

Base: 092624bd1f04d673d454591f617d8fde3525320f. NO_GO. This is a partial offline result, not a native registration or complete city hierarchy.

Directly read CTY, CNY, STT, ASC from eight local regional ISO copies. Italy and Scandinavia copies are incomplete as whole ISO files but all four relevant file extents were available and decoded. No fresh whole-image hash check; no CD_7190 used.

## Actual executed controls
- 585608 CTY rows, 9155 CNY rows, 2609 STT rows; all CTY->CNY->STT references in range; all referenced, nondecreasing CNY and STT order. ASC tag = STT ordinal modulo 256 for all 585608 rows. Prefix decoding recovered all 585608 CTY names in order.
- CNY record body: LE16 ordinal, LE16 STT reference, 26 zero bytes, 36-byte NUL-padded label, 108 zero bytes. Reconstructed all 9155 complete bodies exactly from decoded field values.
- STT record body: LE16 ordinal, 22 zero bytes, 36-byte NUL-padded label, one explicit byte at +60, 53 zero bytes. Reconstructed all 2609 bodies exactly from decoded field values. This does not establish the semantics of all zero fields or a rule for assigning +60.
- In eight leave-one-region-out controls, the other seven predicted 135 CNY and 81 STT byte positions that were always zero (including unused name-padding positions); no nonzero violation in any held-out region.
- STT +60 forms contiguous ascending groups (26 or 27 groups per reference). Same label Bretagne: 7 in BNL, 8 in SP/UK; Zeeland: 13 in BNL/UK, 14 in SP. Thus the code is not a universal country identifier; geographic group semantics and native consumers remain unproved.
- ASC catalogue: 33/33 non-FFFFFFFF entries point to the first CTY ordinal beginning with byte 0x42+slot. 167 slots with FFFFFFFF nonetheless have an existing matching first letter. Cannot derive the writer's selection rule from first occurrence alone.
- 1717/9155 CNY names match their STT parent name byte for byte; equality is not an invariant.

## Author-only detached fields
Two separate laboratory ZIPs built twice each in separate Python subprocesses; exact equality, CRC and member SHA-256 verified. Cross-profile inputs rejected. Each embeds its own unchanged H6 ZIP, a 174-byte authored CNY body (KHARKIV RAION), explicit STT field record (KHARKIV OBLAST, +60 null), ASC group/name sections, and provenance manifest. Contemporary lab geography policy, not OEM hierarchy semantics; https://decentralization.gov.ua/newrayons/1401/communities identifies both communities in Kharkiv Raion. No full CNY/STT/ASC promoted, unknown headers and ASC catalogue not fabricated. No modifications to prior H6.

| Profile | bytes | SHA-256 |
|---|---:|---|
| kharkiv | 3141624 | 83cb27371134887bd8ca9bd793afe9af8df601b02eff6cc1c806d43ca14a24bd |
| greater | 3033680 | c854401ae21b0bf0f109ede74bae8f02eb47880009870e72b4b8c0ab4aabe08e |

Local script H7-city-hierarchy.py and JSON receipt distributed separately. No six-agent execution or new native binary experiment in this session. Main, H6 and validator v2 untouched. BLOCKER 001 open; no installation ISO.
