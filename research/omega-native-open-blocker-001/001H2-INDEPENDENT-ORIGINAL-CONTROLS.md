# 001-H2 independent original-resource controls

Base: 68b275b299f6941cf719429a48e92fa5e7f495f6. Code commit: 63f3243a89a4220d7eb6f8bf2a6f35be2ce9721b. Native acceptance: NO_GO.

## Executed original-media experiments

Read ISO9660 directory records directly from eight regional images. Six complete images matched the previously recorded SHA-256 digests; the locally available Italy and Scandinavia copies are incomplete. Do not classify them as fully verified images. All eight DB directories were readable and contained 23 entries. No CD_7190 was opened. No OEM payload is published.

| CD | Available compressed resources decoded | Blocks | Logical bytes |
|---|---:|---:|---:|
| 7178 | 14 | 131107 | 402740897 |
| 7182 | 14 | 202219 | 621195878 |
| 7183 | 14 | 156598 | 481046346 |
| 7184 | 14 | 54303 | 166791634 |
| 7185 (partial) | 8 | 17853 | 54832970 |
| 7186 (partial) | 8 | 13470 | 41371163 |
| 7187 | 14 | 156684 | 481310097 |
| 7188 | 14 | 90182 | 277018473 |
| Total | 100 | 822416 | 2526307458 |

For each available compressed resource, the original file begins with zip\x01, logical block size is 3072, the offset table spans exactly the resource, and each compressed interval is one complete zlib stream. All 100 observed maximum packed block sizes equal their declared maximum. This is a structural/decoding result, not semantic completeness or native registration.

Italy actual 377010176 vs expected 496926720 bytes; Scandinavia actual 410088896 vs expected 501352448. Both lack complete readable extents for MP0, PDX, PTI, PTP, RL, RT, TYP and ZONE.CFG in these local copies. Their ABC and AFF digests match earlier archive records.

ABC: two little-endian lengths at 86 and 90 equal size minus 94 in all eight. Reconstructed only this section, not an OEM header: 8/8 byte-exact. The final byte is 0x3A on seven and 0x60 on UK. Four different pre-final symbol sequences. This is independent evidence against a universal final colon assumption. The native reader's actual handling remains a separate claim.

AFF: all eight decode to 138 bytes; only offsets 48..62 vary across samples. Re-encoding the single-block wrapper in memory with zlib level 9 reproduces all eight complete AFF files byte for byte. Levels 7 and 8 also reproduce the original compressed streams. No author regional field semantics inferred.

## Reproduce

Use the accompanying Python reader with Python 3.11+ against authorized original regional ISO files. Example: python3 001H2-original-reader.py --full-hash /path/to/CD_7184.iso

The script was executed on all eight local images, yielding 100 decoded containers, 822416 blocks and 2526307458 logical bytes; 8 ABC section round trips and 8 AFF full container round trips. The independent code blob SHA-1 is 4be842e5eff00bb78ca3a47cdb2b2af9c4a74b7e; local SHA-256 858778b48fe43db8b07e6b06584466e0fb4d23b9159820e32cf95b7984b0fda5. The published code blob was read back and matched the executed local code.

## Remaining boundary

The actual RM media-notification-to-provider activation and native registration are not observed. The pinned 001H-CDFS-RM-HANDOFF and 001H-STOCK-PATH-AND-EXPERIMENT reports establish static relations, not an observed state machine. No fresh original RM binary experiment or six-agent execution was available in this session. No native NaviDB invocation performed. The compressed-resource catalogue cannot establish a minimal startup resource set. The physical test remains the agreed single-disc stationary video; no logs are required from the owner. Main, firmware, earlier transactions and validator v2 were not edited. No ISO built. This is a partial campaign result, not closure of blocker 001.
