/* Authored QEMU R2D reset diagnostic, not Siemens firmware or bootloader.
 * The exact same position-independent fixture runs in pflash and Linux -kernel
 * loader trials. Reads only documented on-chip registers. No BSC programming.
 * First store is a test word at the Area 3 location the stock image requires.
 */
        .section .text
        .align  2
        .global _start
_start:
        stc     sr,r4
        stc     vbr,r5
        mov.l   .Lbcr1,r0
        mov.l   @r0,r1
        mov.l   .Lbcr2,r0
        mov.w   @r0,r2
        extu.w  r2,r2
        mov.l   .Lmcr,r0
        mov.l   @r0,r3
        mov.l   .Lmmucr,r0
        mov.l   @r0,r6
        mov.l   .Lrtcsr,r0
        mov.w   @r0,r10
        extu.w  r10,r10
        mov.l   .Lstacktop,r15
        mov.l   .Lpattern,r7
        mov.l   r7,@-r15        /* first write made by this diagnostic */
        mov.l   @r15,r11
        mov.l   .Lstackp1,r0
        mov.l   @r0,r12
        mov.l   .Lout,r8
        mov.l   r1,@(0,r8)
        mov.l   r2,@(4,r8)
        mov.l   r3,@(8,r8)
        mov.l   r4,@(12,r8)
        mov.l   r5,@(16,r8)
        mov.l   r6,@(20,r8)
        mov.l   r10,@(24,r8)
        mov.l   r11,@(28,r8)
        mov.l   r12,@(32,r8)
        mov.l   r15,@(36,r8)
        mov.l   .Ldone,r0
        mov.l   r0,@(40,r8)
1:
        bra     1b
         nop
        .align  2
.Lbcr1:      .long   0xff800000
.Lbcr2:      .long   0xff800004
.Lmcr:       .long   0xff800014
.Lmmucr:     .long   0xff000010
.Lrtcsr:     .long   0xff80001c
.Lstacktop:  .long   0xad4f17e0
.Lstackp1:   .long   0x8d4f17dc
.Lout:       .long   0xac004000
.Lpattern:   .long   0x273a5c61
.Ldone:      .long   0x42335343
