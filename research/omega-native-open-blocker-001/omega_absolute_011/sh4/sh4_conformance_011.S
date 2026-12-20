/* SPDX-License-Identifier: MIT */
/*
 * Standalone SH-4 numerical/ordinary control-flow fixture.
 * Runs only from its own read-only R2D reset flash. No foreign firmware,
 * exception vectors, OS services, register injection, or external I/O.
 */
    .section .text
    .align 2
    .global _start, fixture_hold, fixture_bsr_site, fixture_jsr_site

    .macro emit reg
    mov.l \reg,@r14
    add #4,r14
    .endm

    .macro emit_alu
    emit r3
    movt r2
    emit r2
    .endm

    .macro mac_words
    sts macl,r0
    emit r0
    sts mach,r0
    emit r0
    .endm

    .macro compare_mac_operands
    clrmac
    mov r8,r1
    mac.l @r1+,@r1+
    mac_words
    sub r8,r1
    emit r1

    clrmac
    mov r8,r1
    mov r8,r2
    add #4,r2
    mac.l @r1+,@r2+
    mac_words
    sub r8,r1
    emit r1
    sub r8,r2
    emit r2
    .endm

_start:
    mov.l .Lmail,r13
    mov r13,r14
    add #16,r14
    mov.l .Lalu_table,r8
    mov #ALU_COUNT,r9
    bra .Lalu
      nop
    .align 2
.Lmail:      .long 0xac00b000
.Lalu_table: .long alu_table

.Lalu:
    mov.l @r8+,r4
    mov.l @r8+,r5
    mov.l @r8+,r6
    emit r4
    emit r5
    emit r6

    mov r4,r3
    clrt
    addc r5,r3
    emit_alu
    mov r4,r3
    sett
    addc r5,r3
    emit_alu
    mov r4,r3
    clrt
    subc r5,r3
    emit_alu
    mov r4,r3
    sett
    subc r5,r3
    emit_alu
    mov r4,r3
    sett
    addv r5,r3
    emit_alu
    mov r4,r3
    sett
    subv r5,r3
    emit_alu

    cmp/hi r5,r4
    movt r2
    emit r2
    cmp/gt r5,r4
    movt r2
    emit r2

    mov r4,r3
    shad r6,r3
    emit r3
    mov r4,r3
    shld r6,r3
    emit r3
    mov r4,r3
    clrt
    rotcl r3
    emit_alu
    mov r4,r3
    sett
    rotcr r3
    emit_alu

    dmuls.l r5,r4
    mac_words
    dmulu.l r5,r4
    mac_words
    mov r4,r3
    xtrct r5,r3
    emit r3
    swap.b r4,r3
    emit r3
    swap.w r4,r3
    emit r3
    mov r4,r3
    dt r3
    emit_alu
    dt r9
    bf .Lalu

    mov.l .Ldiv_table,r8
    mov #DIV_COUNT,r9
    bra .Ldiv
      nop
    .align 2
.Ldiv_table: .long div_table
.Ldiv:
    mov.l @r8+,r4
    mov.l @r8+,r5
    mov.l @r8+,r6
    mov r4,r1
    mov r5,r2
    div0u
    .rept 32
    rotcl r2
    div1 r6,r1
    .endr
    rotcl r2
    emit r2
    dmulu.l r2,r6
    sts macl,r0
    clrt
    subc r0,r5
    emit r5
    sts mach,r0
    subc r0,r4
    emit r4
    dt r9
    bf .Ldiv

    mov.l .Lmac_table,r8
    mov #MAC_COUNT,r9
    bra .Lmac
      nop
    .align 2
.Lmac_table: .long mac_table
.Lmac:
    mov.l @r8+,r6
    mov.l @r8+,r0
    lds r0,macl
    mov.l @r8+,r0
    lds r0,mach
    tst r6,r6
    bt .Lmac_wrap
    sets
    bra .Lmac_do
      nop
.Lmac_wrap:
    clrs
.Lmac_do:
    mov r8,r1
    mov r8,r2
    add #4,r2
    mac.l @r1+,@r2+
    sts macl,r0
    emit r0
    sts mach,r0
    tst r6,r6
    bt .Lmac_full
    extu.w r0,r0
.Lmac_full:
    emit r0
    sub r8,r1
    emit r1
    sub r8,r2
    emit r2
    add #8,r8
    dt r9
    bf .Lmac

    clrs
    mov.l .Lalias_pair,r8
    compare_mac_operands

    mov.l .Lalias_ram,r8
    mov.l .Lalias_both_pairs,r1
    mov.l @r1+,r0
    mov.l r0,@r8
    mov.l @r1,r0
    mov.l r0,@(4,r8)
    compare_mac_operands

    mov.l .Lscratch,r11
    mov.l .Lscratch_word,r0
    mov.l r0,@r11
    mov r11,r10
    .rept 4
    mov.b @r10+,r0
    emit r0
    .endr
    sub r11,r10
    emit r10
    mov r11,r10
    .rept 2
    mov.w @r10+,r0
    emit r0
    .endr
    sub r11,r10
    emit r10

    mov r11,r0
    mov.b @r0+,r0
    emit r0
    mov r11,r0
    mov.w @r0+,r0
    emit r0
    mov r11,r0
    mov.l @r0+,r0
    emit r0

    ldc r11,gbr
    mov.l .Lscratch_word2,r0
    mov.l r0,@(4,gbr)
    mov #0x2a,r0
    mov.b r0,@(1,gbr)
    mov.l .Lscratch_half,r0
    mov.w r0,@(2,gbr)
    mov.l @(0,gbr),r0
    emit r0
    mov.w @(2,gbr),r0
    emit r0
    mov.b @(5,gbr),r0
    emit r0
    mov.l @(4,gbr),r0
    emit r0

    bra .Lbranches
      nop
    .align 2
.Lalias_pair:    .long alias_mac_pairs
.Lalias_both_pairs: .long alias_mac_pairs+8
.Lalias_ram:     .long 0xac018000
.Lscratch:       .long 0xac010000
.Lscratch_word:  .long SCRATCH_WORD
.Lscratch_word2: .long 0xa9e20b75
.Lscratch_half:  .long 0x000091c3

.Lbranches:
    mov #0,r3
    .if BRANCH_CONTROL
    clrt
    .else
    sett
    .endif
    bt/s .Lbt_taken
      clrt
    add #19,r3
.Lbt_taken:
    emit_alu

    mov #0,r3
    clrt
    bt/s .Lbt_not
      sett
    add #19,r3
.Lbt_not:
    emit_alu

    mov #0,r3
    clrt
    bf/s .Lbf_taken
      sett
    add #21,r3
.Lbf_taken:
    emit_alu

    mov #0,r3
    sett
    bf/s .Lbf_not
      clrt
    add #21,r3
.Lbf_not:
    emit_alu

    mov #0,r3
    sett
    bt .Lbt_plain_taken
    add #23,r3
.Lbt_plain_taken:
    emit_alu

    mov #0,r3
    clrt
    bt .Lbt_plain_not
    add #23,r3
.Lbt_plain_not:
    emit_alu

    mov #0,r3
    bra .Lbra
      add #11,r3
    add #29,r3
.Lbra:
    emit r3

    mov #0,r3
fixture_bsr_site:
    bsr .Lbsr_target
      add #3,r3
    add #5,r3
    emit r3
    emit r6

    mov #0,r3
    mov.l .Lindirect,r1
    mov.l .Lother,r5
fixture_jsr_site:
    jsr @r1
      mov r5,r1
    add #17,r3
    emit r3
    emit r6
    emit r1

    mov r14,r0
    sub r13,r0
    add #-16,r0
    mov.l r0,@(4,r13)
    mov.l .Lversion,r0
    mov.l r0,@(8,r13)
    mov.l .Ldone,r0
    mov.l r0,@r13
fixture_hold:
    bra fixture_hold
      nop

.Lbsr_target:
    sts pr,r6
    rts
      add #7,r3
.Ljsr_target:
    sts pr,r6
    add #13,r3
    rts
      add #11,r3
.Llegal_other_target:
    sts pr,r6
    add #83,r3
    rts
      nop

    .align 2
.Lindirect:  .long .Ljsr_target
.Lother:     .long .Llegal_other_target
.Lversion:   .long 0x00010000
.Ldone:      .long 0x31433453
/* Publish the ordinary alternate target via a table symbol for the oracle. */
    .global fixture_other
    .set fixture_other,.Llegal_other_target

    .include "vectors.inc"
