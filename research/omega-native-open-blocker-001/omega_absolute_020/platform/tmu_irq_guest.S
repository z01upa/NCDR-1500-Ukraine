/* SPDX-License-Identifier: GPL-2.0-or-later
 * Authored SH-4 R2D guest. Normal guest TMU/INTC operations only.
 * CASE_ID: 0 = start masked, stop, late enable. 1 = start already
 * enabled. 2 = never start, late enable. INTEVT is read in the actual
 * guest exception handler; no host IRQ injection takes place.
 */
.section .text
.global _start
_start:
    mov.l .Lreceipt,r10
    mov.l .Lmagic,r0
    mov.l r0,@r10
    mov #0,r0
    mov.l r0,@(4,r10)      /* done */
    mov.l r0,@(8,r10)      /* total IRQ count */
    mov.l r0,@(12,r10)     /* count before late enable */
    mov.l r0,@(16,r10)     /* TCR before late enable */
    mov.l r0,@(20,r10)     /* first INTEVT */
    mov.l r0,@(24,r10)     /* first IRQ phase */
    mov.l r0,@(28,r10)     /* handler TCR on entry */
    mov.l r0,@(32,r10)     /* handler TCR after ACK */
    mov.l r0,@(36,r10)     /* final TCR */
    mov.l r0,@(40,r10)     /* phase */
    mov.l r0,@(44,r10)     /* final TSTR */
    mov.l r0,@(48,r10)     /* TSTR just before late enable */
    mov.l r0,@(52,r10)     /* TCNT at initial load */
    mov.l r0,@(56,r10)     /* TCNT before late enable */
    mov.l .Lvbr,r0
    ldc r0,vbr
    mov.l .Lipra,r1
    mov.w .Lpriority,r0
    mov.w r0,@r1
    mov.l .Ltmu,r8
    mov #0,r0
    mov.b r0,@(4,r8)      /* stop TMU0 */
    .if CASE_ID==1
        mov #0x21,r0      /* UNIE=1; peripheral clock /16 */
    .else
        mov #0x01,r0      /* UNIE=0; peripheral clock /16 */
    .endif
    mov.w r0,@(0x10,r8)
    mov #59,r0            /* 60 clock periods -> 16 us underflow */
    mov.l r0,@(8,r8)      /* TCOR */
    mov.l r0,@(12,r8)     /* TCNT */
    mov.l @(12,r8),r0
    mov.l r0,@(52,r10)
    mov.l .Lsr,r0
    ldc r0,sr             /* guest accepts TMU priority 4; IMASK=3 */
    mov #1,r0
    mov.l r0,@(40,r10)
    .if CASE_ID < 2        /* closed negative: never arm the timer */
        mov.b r0,@(4,r8)
    .endif
    mov.w .Lbudget,r6
.Lwait1:
    dt r6
    bf .Lwait1            /* bounded dwell, longer than the 16 us period */
    mov #0,r0
    mov.b r0,@(4,r8)      /* stop before sole late enable; no new event */
    mov.b @(4,r8),r0
    mov.l r0,@(48,r10)
    mov.l @(12,r8),r0
    mov.l r0,@(56,r10)
    mov.w @(0x10,r8),r0
    mov.l r0,@(16,r10)
    mov.l @(8,r10),r0
    mov.l r0,@(12,r10)
    mov #2,r0
    mov.l r0,@(40,r10)
    mov.w .Llate,r0
    mov.w r0,@(0x10,r8)   /* enable UNIE, preserve existing UNF */
    mov.w .Lbudget,r6
.Lwait2:
    dt r6
    bf .Lwait2            /* after ACK, allow duplicate to be observed */
    mov.b @(4,r8),r0
    mov.l r0,@(44,r10)
    mov.w @(0x10,r8),r0
    mov.l r0,@(36,r10)
    mov #1,r0
    mov.l r0,@(4,r10)
.Lfinish:
    bra .Lfinish
    nop

.align 2
.Lreceipt:  .long 0xac008000
.Lmagic:    .long 0x30324d54
.Lvbr:      .long 0xa0000000
.Lipra:     .long 0xffd00004
.Ltmu:      .long 0xffd80000
.Lsr:       .long 0x40000030
.Lpriority: .short 0x4000
.Llate:     .short 0x0121
.Lbudget:   .short 10003

.org 0x600
    mov.l .LIreceipt,r1
    mov.l @(8,r1),r5
    add #1,r5
    mov.l r5,@(8,r1)
    mov r5,r0
    cmp/eq #1,r0
    bf .Lduplicate
    mov.l .LIevent,r3
    mov.l @r3,r0
    mov.l r0,@(20,r1)
    mov.l @(40,r1),r0
    mov.l r0,@(24,r1)
    mov.l .LItmu,r3
    mov.w @(0x10,r3),r0
    mov.l r0,@(28,r1)
    and #0xff,r0
    mov.w r0,@(0x10,r3)    /* ACK: clear UNF, keep UNIE/divider. */
    mov.w @(0x10,r3),r0
    mov.l r0,@(32,r1)
    mov #0,r0
    mov.b r0,@(4,r3)       /* prevent second periodic overflow */
    rte
    nop
.Lduplicate:
    mov #2,r0
    mov.l r0,@(4,r1)
    bra .Lduplicate
    nop

.align 2
.LIreceipt: .long 0xac008000
.LIevent:   .long 0xff000028
.LItmu:     .long 0xffd80000
