/*
 * OMEGA 018: authored virtual R2D timer client. Not a Siemens image.
 * Two documented TMU channels, each naturally reaches its public IRQ
 * vector. Read and clear each source then stop that channel.
 */
    .section .text
    .global _start
    .equ COMPLETE, 4
    .equ COUNT, 8
    .equ TSTR_AFTER, 12
    .equ TCOR0_READBACK, 16
    .equ TCOR1_READBACK, 20
    .equ TRACE_ROWS, 24
_start:
    mov.l .Lreceipt, r10
    mov.l .Lmagic, r0
    mov.l r0, @r10
    mov #0, r0
    mov.l r0, @(COMPLETE,r10)
    mov.l r0, @(COUNT,r10)
    mov.l .Lvbr, r0
    ldc r0, vbr
    mov.l .Lipra, r1
    mov.w .Lpriorities, r0
    mov.w r0, @r1

    mov.l .Ltmu, r8
    mov #0, r0
    mov.b r0, @(4,r8)
    mov #0x21, r0
    mov.w r0, @(0x10,r8)
    mov #0x20, r0
    mov.w r0, @(0x1c,r8)
    mov.l .Lreload0, r0
    mov.l r0, @(8,r8)
    mov.l r0, @(0xc,r8)
    mov.l .Lreload1, r0
    mov.l r0, @(0x14,r8)
    mov.l r0, @(0x18,r8)
    mov.l @(8,r8), r0
    mov.l r0, @(TCOR0_READBACK,r10)
    mov.l @(0x14,r8), r0
    mov.l r0, @(TCOR1_READBACK,r10)

    /* Normal documented guest IRQ setup, independent of any OEM state. */
    mov.l .Lsr, r0
    ldc r0, sr
    /* The 125000 DT/BF pairs give 250000 instructions (8 ms at +5).
       The short start/sample overhead is bounded in the host readback.
       The first underflow occurs later in both fixtures. */
    mov.l .Lbudget, r6
    mov #3, r0
    mov.b r0, @(4,r8)
.Lsample:
    dt r6
    bf .Lsample
    mov.l @(0xc,r8), r0
    mov.l r0, @(56,r10)
    mov.l @(0x18,r8), r0
    mov.l r0, @(60,r10)
.Lwait:
    mov.l @(COUNT,r10), r0
    cmp/eq #2, r0
    bf .Lwait
    mov.b @(4,r8), r0
    mov.l r0, @(TSTR_AFTER,r10)
    mov #1, r0
    mov.l r0, @(COMPLETE,r10)
.Lfinished:
    bra .Lfinished
    nop

    .align 2
.Lreceipt:
    .long 0xac008000
.Lmagic:
    .long 0x38554d54
.Lvbr:
    .long 0xa0000000
.Lipra:
    .long 0xffd00004
.Ltmu:
    .long 0xffd80000
.Lsr:
    .long 0x40000030
.Lpriorities:
    .short 0x4500
    .align 2
.Lreload0:
    .long TCOR0
.Lreload1:
    .long TCOR1
.Lbudget:
    .long 125000

    .org 0x600
vector:
    mov.l .LIreceipt, r1
    mov.l @(COUNT,r1), r5
    mov r5, r0
    cmp/eq #0, r0
    bt .Lstore
    cmp/eq #1, r0
    bf .Lunexpected
.Lstore:
    mov r5, r2
    shll2 r2
    shll2 r2
    add #TRACE_ROWS, r2
    add r1, r2
    mov.l .LIevt, r3
    mov.l @r3, r4
    mov.l r4, @r2
    mov.l .LItmu, r3
    mov.b @(4,r3), r0
    mov.l r0, @(12,r2)
    mov.w .LIcode0, r0
    cmp/eq r0, r4
    bt .Lch0
    mov.w .LIcode1, r0
    cmp/eq r0, r4
    bf .Lunexpected
    mov.w @(0x1c,r3), r0
    mov.l r0, @(4,r2)
    and #0xff, r0
    mov.w r0, @(0x1c,r3)
    mov.w @(0x1c,r3), r0
    mov.l r0, @(8,r2)
    mov.b @(4,r3), r0
    and #1, r0
    bra .Lcheckin
    nop
.Lch0:
    mov.w @(0x10,r3), r0
    mov.l r0, @(4,r2)
    and #0xff, r0
    mov.w r0, @(0x10,r3)
    mov.w @(0x10,r3), r0
    mov.l r0, @(8,r2)
    mov.b @(4,r3), r0
    and #2, r0
.Lcheckin:
    mov.b r0, @(4,r3)
    add #1, r5
    mov.l r5, @(COUNT,r1)
    rte
    nop
.Lunexpected:
    mov #2, r0
    mov.l r0, @(COMPLETE,r1)
    bra .Lunexpected
    nop

    .align 2
.LIreceipt:
    .long 0xac008000
.LIevt:
    .long 0xff000028
.LItmu:
    .long 0xffd80000
.LIcode0:
    .short 0x400
.LIcode1:
    .short 0x420
