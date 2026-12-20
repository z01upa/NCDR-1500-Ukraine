/* SPDX-License-Identifier: MIT */
/* Authored matrix and finite conversions use only CPU registers and ordinary
 * SDRAM; no OS, peripheral I/O, exception dispatch or externally supplied data. */
    .section .text
    .align 2
    .global _start, fixture_hold

    .macro readfr reg
    mov.l @r8+,r0
    lds r0,fpul
    fsts fpul,\reg
    .endm
    .macro emit
    sts fpul,r0
    mov.l r0,@r14
    add #4,r14
    .endm
    .macro emitfr reg
    flds \reg,fpul
    emit
    .endm

_start:
    mov.l .Lmail,r13
    mov r13,r14
    add #16,r14
    mov #0,r10                  /* RN first, PR=0, FR=0 */
.Lmode:
    lds r10,fpscr
    mov.l .Ltable,r8
    frchg
    readfr fr0
    readfr fr1
    readfr fr2
    readfr fr3
    readfr fr4
    readfr fr5
    readfr fr6
    readfr fr7
    readfr fr8
    readfr fr9
    readfr fr10
    readfr fr11
    readfr fr12
    readfr fr13
    readfr fr14
    readfr fr15
    frchg                         /* matrix stays in the opposite bank */
    readfr fr0                    /* sentinels in the visible bank */
    readfr fr15
    readfr fr8
    readfr fr9
    readfr fr10
    readfr fr11
    ftrv xmtrx,fv8
    emitfr fr8
    emitfr fr9
    emitfr fr10
    emitfr fr11
    readfr fr4
    readfr fr5
    readfr fr6
    readfr fr7
    fipr fv4,fv8
    emitfr fr11
    frchg
    emitfr fr0
    emitfr fr15
    frchg
    emitfr fr0
    emitfr fr15

    /* Little-endian memory stream explicitly names the even (= high word)
     * and odd (= low word) FP registers; no host binary casts are involved. */
    readfr fr4
    readfr fr5
    mov.l .Lprecision,r0
    or r10,r0
    lds r0,fpscr                  /* PR=1, FR remains 0 */
    fcnvds dr4,fpul
    emit
    ftrc dr4,fpul
    emit
    mov.l @r8+,r0
    lds r0,fpul
    fcnvsd fpul,dr6
    mov.l @r8+,r0
    lds r0,fpul
    float fpul,dr0
    lds r10,fpscr                 /* back to PR=0 to observe pairs */
    emitfr fr6
    emitfr fr7
    emitfr fr0
    emitfr fr1

    tst r10,r10
    bf .Lfinish
    bra .Lmode
      mov #1,r10                  /* RZ */
.Lfinish:
    mov r14,r0
    sub r13,r0
    add #-16,r0
    mov.l r0,@(4,r13)
    mov.l .Lformat,r0
    mov.l r0,@(8,r13)
    mov.l .Lmarker,r0
    mov.l r0,@r13
fixture_hold:
    bra fixture_hold
      nop

    .align 2
.Lmail:      .long 0xac00c000
.Lmarker:    .long 0x33555046
.Lformat:    .long 0x00030000
.Lprecision: .long 0x00080000
.Ltable:     .long fixture_table
    .include "vectors.inc"
