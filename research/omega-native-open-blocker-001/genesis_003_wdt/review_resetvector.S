/* Two authored entry points: R2D's optional direct-boot veneer and architectural flash vector. */
    .text
    .global _start
_start:
    mov.l .Lscratch,r1
    mov.l .Lcounter,r3
    mov.l .Lcontrol,r4
    mov.l @r1,r0
.if DIRECT
    tst r0,r0
    bf .Lveneer_again
    mov #17,r0
    mov.l r0,@r1
    mov.l .Lcnt,r0
    mov.w r0,@r3
    mov.l .Lcsr,r0
    mov.w r0,@r4
    bra .Lhalt
    nop
.Lveneer_again:
    mov #51,r6
.else
    mov #34,r6
.endif
    /* Which vector did we enter? Read WTCSR before freezing WTCNT for a stable snapshot. */
    mov.l r0,@(4,r1)
    mov.b @r4,r0
    extu.b r0,r0
    mov.l r0,@(8,r1)
    mov.b @r3,r0
    extu.b r0,r0
    mov.l r0,@(28,r1)
.if DIRECT == 0
    /* No WTCSR/WTCNT write yet: does an internally reset WDT keep ticking? */
    mov.l .Lwait,r7
.Ldelay:
    dt r7
    bf .Ldelay
.endif
    mov.b @r3,r0
    extu.b r0,r0
    mov.l r0,@(32,r1)
    mov.l @(8,r1),r0
    mov.l .Lkey,r5
    and #0x7f,r0
    or r5,r0
    mov.w r0,@r4
    mov.b @r3,r0
    extu.b r0,r0
    mov.l r0,@(12,r1)
    mov.l .Lexpevt,r5
    mov.l @r5,r0
    mov.l r0,@(16,r1)
    stc vbr,r0
    mov.l r0,@(20,r1)
    stc sr,r0
    mov.l r0,@(24,r1)
    mov.l r6,@r1
.Lhalt:
    sleep
    bra .Lhalt
    nop

    .align 2
.Lscratch:  .long 0xac3e0000
.Lcounter:  .long 0xffc00008
.Lcontrol:  .long 0xffc0000c
.Lexpevt:   .long 0xff000024
.Lkey:      .long 0x0000a500
.Lcnt:      .long 0x00005afe
.Lcsr:      .long CONTROL_WRITE
.Lwait:     .long 100000
