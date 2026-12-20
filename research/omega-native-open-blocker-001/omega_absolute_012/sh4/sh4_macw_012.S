/* SPDX-License-Identifier: MIT */
/*
 * Standalone two-step signed MAC.W experiment.
 * Runs from authored read-only R2D reset flash; it needs no bootloader,
 * OS, traps, interrupts, MMU setup, or external input. Memory writes are
 * confined to an ordinary SDRAM observation buffer and a 12-byte operand
 * copy. SETS/CLRS select only the ordinary MAC saturation bit.
 */
    .section .text
    .align 2
    .global _start, fixture_hold

    .macro emit reg
    mov.l \reg,@r14
    add #4,r14
    .endm

    .macro acc_prepare
    lds r5,macl
    lds r6,mach
    sett
    .endm

    .macro snap m,n
    sts macl,r0
    emit r0
    sts mach,r0
    emit r0
    mov \m,r0
    sub r11,r0
    emit r0
    mov \n,r0
    sub r12,r0
    emit r0
    movt r0
    emit r0
    .endm

    .macro both_alias
    mac.w @r1+,@r1+
    snap r1,r1
    mac.w @r1+,@r1+
    snap r1,r1
    .endm

    .macro both_distinct
    mac.w @r1+,@r2+
    snap r1,r2
    mac.w @r1+,@r2+
    snap r1,r2
    .endm

_start:
    mov.l .Lmail,r13
    mov r13,r14
    add #16,r14
    mov.l .Loperands,r15
    mov.l .Ltable,r8
    mov.l .Lcount,r9
    bra .Lrow
      nop
    .align 2
.Lmail:       .long 0xac00b000
.Loperands:   .long 0xac018000
.Ltable:      .long fixture_table
.Lcount:      .long VECTOR_COUNT

.Lrow:
    mov.l @r8+,r7                 /* S selector */
    mov.l @r8+,r5                 /* signed/wrapping low accumulator */
    mov.l @r8+,r6                 /* high accumulator, not a factor */
    mov r8,r10                   /* a,b,c,d in the read-only flash */
    mov.l @r8+,r0
    mov.l r0,@r15
    mov.l @r8+,r0
    mov.l r0,@(4,r15)            /* a,b,c,d copied by the guest */
    add #4,r8                    /* skip duplicate a,c stream */
    mov r10,r1
    mov r15,r2
    add #2,r1
    add #8,r2
    mov.w @r1,r0
    mov.w r0,@r2                 /* separate b,d stream in SDRAM */
    add #4,r1
    add #2,r2
    mov.w @r1,r0
    mov.w r0,@r2

    tst r7,r7
    bt .Lwrap
    sets
    bra .Lmode_ready
      nop
.Lwrap:
    clrs
.Lmode_ready:
    /* Same address register, flash data. */
    acc_prepare
    mov r10,r1
    mov r1,r11
    mov r1,r12
    both_alias

    /* Same address register, guest-written SDRAM data. */
    acc_prepare
    mov r15,r1
    mov r1,r11
    mov r1,r12
    both_alias

    /* Distinct registers, separate flash a,c and RAM b,d streams. */
    acc_prepare
    mov r10,r1
    add #8,r1
    mov r15,r2
    add #8,r2
    mov r1,r11
    mov r2,r12
    both_distinct

    /* Distinct registers that start at the exact same address. */
    acc_prepare
    mov r15,r1
    mov r15,r2
    mov r1,r11
    mov r2,r12
    both_distinct

    dt r9
    bt .Lfinish
    bra .Lrow
      nop

.Lfinish:
    clrs
    mov r14,r0
    sub r13,r0
    add #-16,r0
    mov.l r0,@(4,r13)
    mov.l .Lformat,r0
    mov.l r0,@(8,r13)
    mov.l .Lmarker,r0
    mov.l r0,@r13                /* publish marker only after full write */
fixture_hold:
    bra fixture_hold
      nop

    .align 2
.Lmarker:     .long 0x3257434d
.Lformat:     .long 0x00020000
    .include "vectors.inc"
