/* Own isolated CPU-call fixture. This is not NK startup or a CE client. */
.section .text
.global _start
.balign 4
_start:
    mov.l stack,r15
    mov.l receipt,r8
    mov.l nameptr,r4
    mov r8,r5
    add #4,r5
    mov.l map_entry,r0
    jsr @r0
     nop
    mov.l r0,@r8
    tst r0,r0
    bt done
    mov r0,r5
    mov.l raw_out,r4
    mov #64,r6
    mov.l copy_entry,r0
    jsr @r0
     nop
    mov.l r0,@(8,r8)

    mov.l codec_source,r4
    mov.l codec_source_size,r5
    mov.l codec_out,r6
    mov.l codec_count,r7
    mov.l codec_offset,r1
    mov.l r1,@(16,r15)
    mov #1,r1
    mov.l r1,@(20,r15)
    mov #16,r1
    shll8 r1
    mov.l r1,@(24,r15)
    mov.l codec_entry,r0
    jsr @r0
     nop
    mov.l r0,@(12,r8)
done:
    mov #1,r0
    mov.l r0,@(16,r8)
wait:
    sleep
    bra wait
     nop
.balign 4
stack:              .long 0x8C060000
receipt:            .long 0x8C04E000
raw_out:            .long 0x8C04E088
codec_out:          .long 0x8C04E108
nameptr:            .long romname
map_entry:          .long 0x8C20AA68
copy_entry:         .long 0x8C2157E8
codec_entry:        .long 0x8C20F2FC
codec_source:       .long SRC
codec_source_size:  .long STORED
codec_offset:       .long 135168
codec_count:        .long 1230
romname:
    .short 0x4C, 0x4B, 0x38, 0x34, 0x31, 0x5F, 0x31, 0x37, 0x2E, 0x66, 0x6E, 0x74, 0
