# GENESIS FINAL – runtime reference

The primary ISO view is parsed read-only using the existing strict ISO9660
path-table and extent validator. The new opt-in accepts exactly an omitted
';1' on otherwise-valid file identifiers; directory and path-table rules
remain unchanged. An absent ISO or extracted directory means not tested.
Exact matching extracted files verify logical image contents, not optical
tracks or the original drive's behavior. Supplementary directory contents
are not independently verified here.

CD_7190 is kept separate from all map-only references even if map files are
present. No setup/data binaries are executed and no disc is mounted in an
emulated or real Siemens system by this audit.

An ABC format version or CD label is not DBVersion. For native acceptance,
run the legally available unmodified NCDR runtime on an original working
map reference and capture verified mount/cold open, provider creation and
read of stock resources, DBVersion from that provider, close and reopen.
Repeat on one compiled target revision only after its mandatory resources
and transport rules pass their independent gates. The ISO provides no raw
lead-in/drive TOC, subchannel, or physical-read evidence. Physical acceptance
requires the user's separate approval.
