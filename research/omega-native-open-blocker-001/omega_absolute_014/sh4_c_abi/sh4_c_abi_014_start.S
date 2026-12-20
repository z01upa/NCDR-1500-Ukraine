/* SPDX-License-Identifier: MIT */
/* Authored reset shim for ordinary C code resident in the same private flash. */
    .section .text.boot,"ax"
    .align 2
    .global _start,fixture_hold,a14_stack_pointer
_start:
    mov.l .Llinked,r0
    jmp @r0
      nop
start_c:
    mov.l .Ltop,r15
    mov.l .Lmain,r0
    jsr @r0
      nop
fixture_hold:
    bra fixture_hold
      nop
a14_stack_pointer:
    rts
      mov r15,r0
    .align 2
.Llinked: .long start_c
.Ltop:    .long 0xac010000
.Lmain:   .long a14_program
