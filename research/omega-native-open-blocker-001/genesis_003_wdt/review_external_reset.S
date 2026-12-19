/* Authored SH7751R/R2D control. No Siemens images, other board inputs, optical device or CE calls. */
    .text
    .global _start
_start:
    mov.l .Lscratch,r1
    mov r1,r2
    add #64,r2
    mov.l .Lcounter,r3
    mov.l .Lcontrol,r4
    mov.l .Lexpevt,r5
    mov.l @r1,r0
    tst r0,r0
    bf .Lafter_reset
    mov.b @r3,r0
    extu.b r0,r0
    mov.l r0,@(4,r1)
    mov.b @r4,r0
    extu.b r0,r0
    mov.l r0,@(8,r1)
    mov.l @r5,r0
    mov.l r0,@(12,r1)
    stc vbr,r0
    mov.l r0,@(16,r1)
    stc sr,r0
    mov.l r0,@(20,r1)

    mov.l .Lcnt_value,r0
    mov.w r0,@r3
    mov.l .Lcsr_value,r0
    mov.w r0,@r4
    mov.b @r3,r0
    extu.b r0,r0
    mov.l r0,@(24,r1)
    mov.b @r4,r0
    extu.b r0,r0
    mov.l r0,@(28,r1)
    mov.l .Ldirty_expevt,r0
    mov.l r0,@r5
    mov.l @r5,r0
    mov.l r0,@(32,r1)
    mov.l .Ldirty_vbr,r0
    ldc r0,vbr
    stc vbr,r0
    mov.l r0,@(36,r1)
    mov #17,r0
    mov.l r0,@r1
.Lresume_control:
    /* Re-read device, not just old SDRAM snapshots, after every pause/resume. */
    mov.b @r3,r0
    extu.b r0,r0
    mov.l r0,@r2
    mov.b @r4,r0
    extu.b r0,r0
    mov.l r0,@(4,r2)
    mov.l @(8,r2),r0
    add #1,r0
    mov.l r0,@(8,r2)
    bra .Lresume_control
    nop

.Lafter_reset:
    mov.l r0,@(60,r1)
    /* Read before any second-boot writes to the device(s) under test. */
    mov.b @r3,r0
    extu.b r0,r0
    mov.l r0,@(40,r1)
    mov.b @r4,r0
    extu.b r0,r0
    mov.l r0,@(44,r1)
    mov.l @r5,r0
    mov.l r0,@(48,r1)
    stc vbr,r0
    mov.l r0,@(52,r1)
    stc sr,r0
    mov.l r0,@(56,r1)
    mov #34,r0
    mov.l r0,@r1
.Lhalt:
    sleep
    bra .Lhalt
    nop

    .align 2
.Lscratch:      .long 0xac3e0000
.Lcounter:      .long 0xffc00008
.Lcontrol:      .long 0xffc0000c
.Lexpevt:       .long 0xff000024
.Lcnt_value:    .long 0x00005a5d
.Lcsr_value:    .long 0x0000a543 /* TME=0, WT/IT=1, CKS=3: no autonomous WDT reset. */
.Ldirty_expevt: .long 0x000001e0
.Ldirty_vbr:    .long 0xac3e0100
