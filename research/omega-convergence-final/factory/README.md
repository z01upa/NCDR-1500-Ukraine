# Same-source map transaction (NO_GO)

Run with an absolute standalone package root W, Python 3.12, assertions enabled:

    bash check.sh "$W" | cmp - CHECK.txt

The commands in check.sh also provide a reproducible, customizable example.
Use transaction.py W build OUT.MAP_LAB_ONLY followed by transaction.py W
verify OUT.MAP_LAB_ONLY, with identical --source, --source-sha256,
--city, --profile uk|ascii and --bbox arguments. Optional --overrides,
--budget and --pitch DX DY. Use a fresh path under a trusted local directory,
one writer per output. Verify rebuilds from the original OSM source,
not from hashes supplied by the output. Stage and destination are on the
same filesystem. A failed build never publishes a partially built set;
a hard interruption may leave an unpublished temporary staging folder.

Nine ATLAS experimental files are kept together with detached explicit
junction lists. The result is not a
complete map: Grid.DETACHED_ONLY contains only known spans from a single
spatial level. Names are the decimal physical offsets. No fill is applied
to unknown bytes. Decoding extents from the big-endian directory independently
checks frame length, absolute position, item count, anchor-to-cell assignment
and payload coverage. Changing pitch changes the transaction even when the
MP0 remains unchanged. The feature subset is not a coverage or clipping
guarantee. Unsupported resources, absent registration and traffic restrictions
prevent release. No image generation or optical writes.

Kharkiv test source © OpenStreetMap contributors, ODbL. Use only for laboratory
research; not for driving or assessing present road safety.

Optional --four-levels creates an additional multilevel sparse span set using
the sibling fea/levels.py. Pitches are laboratory choices, not proven zoom
semantics. Test repeated full builds with bash check_levels.sh "$W". Atomic
no-replace publication uses renameat2 on Linux (tested), renamex_np on macOS
(not tested); unsupported environments fail closed. Verification needs no
publication primitive.

The source files here use independently provisioned dependencies from the standalone laboratory checkpoint (ATLAS and FINAL experiment lanes); this directory by itself is not the complete executable package.
