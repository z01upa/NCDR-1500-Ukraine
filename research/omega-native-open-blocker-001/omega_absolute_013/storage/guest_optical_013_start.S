/* SPDX-License-Identifier: MIT */
/* Author's freestanding CD reader. R2D+, normal POLLED read-only ATAPI. */
        .text
        .section .text.start,"ax"
        .global _start
        .align 2
_start:
        mov.l stack,r15
        mov.l entry,r0
        jsr @r0
         nop
1:      bra 1b
         nop
        .align 2
stack:  .long 0xac03f000
entry:  .long reader_main
