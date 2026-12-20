/* SPDX-License-Identifier: MIT */
/* Authored finite arithmetic only. No OEM code, interrupts, traps, or I/O.
 * The only writes outside CPU registers are to private ordinary SDRAM. */
    .section .text
    .align 2
    .global _start, fixture_hold

    .macro emit
    sts fpul,r0
    mov.l r0,@r14
    add #4,r14
    .endm
    .macro samples
    lds r4,fpul
    fsts fpul,fr0
    lds r5,fpul
    fsts fpul,fr1
    lds r6,fpul
    fsts fpul,fr2
    .endm

_start:
    mov.l .Lmail,r13
    mov r13,r14
    add #16,r14
    mov #0,r10
.Lmode:
    mov.l .Lcount,r9
    mov.l .Ltable,r8
.Lrow:
    mov.l @r8+,r4              /* a multiplier */
    mov.l @r8+,r5              /* b multiplier */
    mov.l @r8+,r6              /* c addend */
    mov.l @r8+,r7              /* independent signed integer */
    lds r10,fpscr               /* PR=0, ordinary RN (0) or RZ (1) */
    samples
    fmac fr0,fr1,fr2
    flds fr2,fpul
    emit
    samples
    fmul fr1,fr0
    flds fr0,fpul
    emit
    fadd fr2,fr0
    flds fr0,fpul
    emit
    lds r7,fpul
    float fpul,fr4
    flds fr4,fpul
    emit
    ftrc fr2,fpul
    emit
    dt r9
    bt .Lnext_mode
    bra .Lrow
      nop
.Lnext_mode:
    tst r10,r10
    bf .Lfinish
    bra .Lmode
      mov #1,r10
.Lfinish:
    mov r14,r0
    sub r13,r0
    add #-16,r0
    mov.l r0,@(4,r13)
    mov.l .Lformat,r0
    mov.l r0,@(8,r13)
    mov.l .Lmarker,r0
    mov.l r0,@r13               /* publish only after all result words */
fixture_hold:
    bra fixture_hold
      nop

    .align 2
.Lmail:   .long 0xac00c000
.Lmarker: .long 0x33555046
.Lformat: .long 0x00030000
.Lcount:  .long VECTOR_COUNT
.Ltable:  .long fixture_table
    .include "vectors.inc"
