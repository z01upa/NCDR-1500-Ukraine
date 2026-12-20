/* SPDX-License-Identifier: MIT
 * Authored, closed integer-only fixture. The stock emulator receives no OEM
 * image, no external messages and no register/RAM state from the monitor.
 */
    .text
    .align 2
    .global _start, fixture_hold
    .include "context_input.inc"

    .macro task_regs base
    mov #\base,r8
    mov #(\base+1),r9
    mov #(\base+2),r10
    mov #(\base+3),r11
    mov #(\base+4),r12
    mov #(\base+5),r13
    mov #(\base+6),r14
    .endm

    .macro record event,pos,ret=0
    .if \ret
    mov r0,r5
    .else
    mov #0,r5
    .endif
    bsr record_event
      mov #\event,r4
    .global \pos
\pos:
    .endm

    .macro handoff src, dst, pos
    mov.l .Lcontexts,r4
    mov.l @(\dst,r4),r5
    mov.l .Lswap,r0
    jsr @r0
      add #\src,r4
    .global \pos
\pos:
    .endm

    .macro plant_guards top,tag
    mov.l \top,r1
    mov #\tag,r0
    mov.l r0,@r1
    add #-112,r1
    add #-112,r1
    add #32,r0
    mov.l r0,@r1
    .endm

_start:
    mov.l .Llinked_entry,r0
    jmp @r0                     /* normalize only our fixture's PFlash alias */
      nop
fixture_entry:
    mov.l .Lmain_top,r15
    plant_guards .Lmain_top,97
    plant_guards .La_top,103
    plant_guards .Lb_top,109

    mov.l .Lcontexts,r4
    mov.l .La_top,r5
    mov.l .La_start,r6
    mov.l .Linit,r0
    jsr @r0
      add #4,r4
    mov.l .Lcontexts,r4
    mov.l .Lb_top,r5
    mov.l .Lb_start,r6
    mov.l .Linit,r0
    jsr @r0
      add #8,r4

    task_regs -40
    mov #81,r0
    mov.l r0,@-r15
    record 1,mark_m1
    handoff 0,4,resume_m1
    record 3,mark_m3
    handoff 0,4,resume_m3
    record 9,mark_m9
    handoff 0,8,resume_m9
    record 12,mark_m12
    add #4,r15
    record 13,mark_m13

    mov.l .Lmail,r1
    mov.l .Lbody_size,r0
    mov.l r0,@(4,r1)
    mov.l .Lformat,r0
    mov.l r0,@(8,r1)
    mov.l .Lmarker,r0
    mov.l r0,@r1                /* completion only after all event writes */
fixture_hold:
    bra fixture_hold
      nop

task_a_start:
    task_regs 22
    mov #TASK_A_R11,r11
    bsr task_a_inner
      nop
    record 7,mark_a7,1
    handoff 4,8,resume_a7
    bra fixture_unreachable
      nop

task_a_inner:
    sts.l pr,@-r15
    mov #41,r0
    mov.l r0,@-r15
    record 2,mark_a2
    handoff 4,0,resume_a2
    record 4,mark_a4
    handoff 4,8,resume_a4
    record 6,mark_a6
    add #4,r15
    lds.l @r15+,pr
    rts
      mov #77,r0               /* ordinary return slot, observed at event 7 */

task_b_start:
    task_regs 42
    bsr task_b_inner
      nop
    record 11,mark_b11,1
    handoff 8,0,resume_b11
    bra fixture_unreachable
      nop

task_b_inner:
    sts.l pr,@-r15
    mov #51,r0
    mov.l r0,@-r15
    record 5,mark_b5
    handoff 8,4,resume_b5
    record 8,mark_b8
    handoff 8,0,resume_b8
    record 10,mark_b10
    add #4,r15
    lds.l @r15+,pr
    rts
      mov #91,r0               /* ordinary return slot, observed at event 11 */

fixture_unreachable:
    bra fixture_unreachable
      nop

record_event:
    mov.l .Lmail,r1
    mov.l @(12,r1),r2
    mov r2,r3
    shll r3
    add r2,r3
    shll2 r3
    shll2 r3                    /* r3 = count * 48 */
    add #16,r3
    add r1,r3
    mov.l r4,@r3
    mov.l r5,@(4,r3)
    mov.l r15,@(8,r3)
    mov.l @r15,r0
    mov.l r0,@(12,r3)
    sts pr,r0
    mov.l r0,@(16,r3)
    mov.l r8,@(20,r3)
    mov.l r9,@(24,r3)
    mov.l r10,@(28,r3)
    mov.l r11,@(32,r3)
    mov.l r12,@(36,r3)
    mov.l r13,@(40,r3)
    mov.l r14,@(44,r3)
    add #1,r2
    rts
      mov.l r2,@(12,r1)

    .align 2
.Llinked_entry: .long fixture_entry
.Linit:         .long sh4_coop_init_014
.Lswap:         .long sh4_coop_swap_014
.Lmail:         .long 0xac00c000
.Lmain_top:     .long 0xac010000
.La_top:        .long 0xac012000
.Lb_top:        .long 0xac014000
.Lcontexts:     .long 0xac01c000
.La_start:      .long task_a_start
.Lb_start:      .long task_b_start
.Lmarker:       .long 0x34585443
.Lformat:       .long 0x000e0000
.Lbody_size:    .long 624
