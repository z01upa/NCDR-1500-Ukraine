/* SPDX-License-Identifier: MIT
 * Independent, fully authored SH-4 register/timer fixtures. No OEM image.
 * SH7751R manual R01UH0457EJ0401 §§5.4, 10.7–10.9, 19.3.
 * One fixture per reset. CASE and LOOPS set by the host harness.
 */

        .macro STORE_INIT
        mov.l   CtrInit,r0
        mov.w   r0,@r10        /* WTCNT needs 5A + data in a word */
        mov.l   CsrInit,r0
        mov.w   r0,@r9         /* WTCSR needs A5 + data in a word */
        .endm

        .macro SNAP co, cs
        mov.b   @r10,r0
        extu.b  r0,r0
        mov.l   r0,@(\co,r8)
        mov.b   @r9,r0
        extu.b  r0,r0
        mov.l   r0,@(\cs,r8)
        .endm

        .macro WAIT count
        mov.l   \count,r13
.Lwait\@:
        dt      r13
        bf/s    .Lwait\@
         nop
        .endm

        .macro SET_CSR value
        mov.l   \value,r0
        mov.w   r0,@r9
        .endm

        .macro SET_COUNT value
        mov.l   \value,r0
        mov.w   r0,@r10
        .endm

        .text
        .global _start
_start:
        .if CASE >= 3 && CASE <= 7
          mov.l MaskableHold,r0  /* capture synchronous test faults without a BL reset */
        .elseif CASE == 20
          mov.l HoldBLOnly,r0    /* isolate BL without an independent IMASK block */
        .else
          mov.l Hold,r0
        .endif
        ldc     r0,sr
        mov.l   ResultAddr,r8
        mov.l   Csr,r9
        mov.l   Ctr,r10
        mov.l   Vector,r0
        ldc     r0,vbr
        mov.l   Magic,r1
        .if CASE == 22 || CASE == 23
          mov.l @(0,r8),r0
          cmp/eq r1,r0
          bt Reentered
        .endif
        mov.l   r1,@(0,r8)
        mov     #CASE,r0
        mov.l   r0,@(8,r8)

        .if CASE == 0         /* cold power-on defaults */
          SNAP 16,20
        .elseif CASE == 1     /* valid P4 writes: two distinct low bytes */
          STORE_INIT
          SNAP 16,20
          SET_COUNT CtrNext
          SET_CSR CsrNext
          SNAP 24,28
        .elseif CASE == 2     /* cross-key and one-bit-near-key negatives */
          STORE_INIT
          SNAP 16,20
          SET_COUNT CtrSwap
          SET_CSR CsrSwap
          SNAP 24,28
          SET_COUNT CtrBit
          SET_CSR CsrBit
          SNAP 32,36
          SET_COUNT CtrNext
          SET_CSR CsrNext
          SNAP 40,44
        .elseif CASE >= 3 && CASE <= 6
          /* Wrong width may ignore or fault. In either case no register write.
           * The authored exception vector skips *only* this one known test
           * instruction after verifying its real SPC and EXPEVT.
           */
          STORE_INIT
          SNAP 16,20
          mov.l   WrongWidthValue,r0
BadWidthAccess:
          .if CASE == 3
            mov.b r0,@r10
          .elseif CASE == 4
            mov.b r0,@r9
          .elseif CASE == 5
            mov.l r0,@r10
          .else
            mov.l r0,@r9
          .endif
          SNAP 24,28
        .elseif CASE == 7     /* Area 7 using an explicit non-cacheable UTLB mapping */
          STORE_INIT
          SNAP 16,20
          mov.l   KnownRamP2,r6
          mov.l   KnownRamMarker,r0
          mov.l   r0,@r6
          mov.l   Pteh,r2
          mov.l   Ptel,r3
          mov.l   Mmucr,r4
          mov     #1,r0
          mov.l   r0,@r4
          .rept 8
            nop
          .endr
          mov.l   Area7Pteh,r0
          mov.l   r0,@r2
          mov.l   Area7Ptel,r0
          mov.l   r0,@r3
          ldtlb
          mov.l   MmucrSlot1,r0  /* explicitly reserve a distinct UTLB slot */
          mov.l   r0,@r4
          .rept 8
            nop
          .endr
          mov.l   RamPteh,r0
          mov.l   r0,@r2
          mov.l   RamPtel,r0
          mov.l   r0,@r3
          ldtlb
          .rept 8
            nop
          .endr
          mov.l   KnownRamP0,r6
          mov.l   @r6,r0
          mov.l   r0,@(48,r8)
          mov.l   CsrAlias,r11
          mov.l   CtrAlias,r12
          mov.b   @r12,r0
          extu.b  r0,r0
          mov.l   r0,@(24,r8)
          mov.b   @r11,r0
          extu.b  r0,r0
          mov.l   r0,@(28,r8)
          mov.l   CtrNext,r0
          mov.w   r0,@r12
          mov.l   CsrNext,r0
          mov.w   r0,@r11
          SNAP 32,36
        .elseif CASE == 8     /* TME stop/read/freeze/resume */
          SET_CSR CsrStop
          SET_COUNT CtrStart
          SNAP 16,20
          WAIT HoldLoops
          SNAP 24,28
          SET_CSR CsrRun
          WAIT TimedLoops
          SET_CSR CsrStop
          SNAP 32,36
          WAIT HoldLoops
          SNAP 40,44
          SET_CSR CsrRun
          WAIT TimedLoops
          SET_CSR CsrStop
          SNAP 48,52
        .elseif CASE == 9     /* keyed feed while enabled vs uninterrupted count */
          SET_CSR CsrStop
          SET_COUNT CtrStart
          SET_CSR CsrRun
          WAIT TimedLoops
          SNAP 16,20
          SET_COUNT CtrStart
          WAIT TimedLoops
          SNAP 24,28
          WAIT TimedLoops
          SET_CSR CsrStop
          SNAP 32,36
        .elseif CASE >= 10 && CASE <= 17 /* exact specified CKS divider set */
          SET_CSR CsrStop
          SET_COUNT CtrStart
          SET_CSR CsrRun
          WAIT TimedLoops
          SNAP 16,20
          SET_CSR CsrStop
          SNAP 24,28
        .elseif CASE >= 18 && CASE <= 21 /* interval overflow and IRQ */
          mov.l   Iprb,r1
          mov.l   Priority,r0
          mov.w   r0,@r1
          mov.w   @r1,r0
          extu.w  r0,r0
          mov.l   r0,@(48,r8)
          SET_CSR CsrStop
          SET_COUNT CtrHigh
          SET_CSR CsrRun
          .if CASE == 20
            /* Keep BL set. On SH gas, ! introduces a comment: != is unsafe. */
          .else
            mov.l Unmask,r0
            ldc r0,sr
          .endif
          WAIT IrqLoops
          SNAP 16,20
          mov.l   @(12,r8),r0
          mov.l   r0,@(52,r8)  /* IRQ count after first wait */
          .if CASE == 20
            mov r8,r3
            add #64,r3
            stc sr,r0
            mov.l r0,@(0,r3)
            mov.l Unmask,r0
            ldc r0,sr          /* release an interrupt already requested under BL */
            WAIT IrqLoops
            stc sr,r0
            mov.l r0,@(4,r3)
          .endif
          mov.l   Hold,r0
          ldc     r0,sr
          SNAP 24,28           /* before explicit stop/ack in the main fixture */
          SET_CSR CsrStop
          SNAP 32,36
        .elseif CASE == 22 || CASE == 23 /* distinct WDT reset requests; no QMP injection */
          SET_CSR CsrStop
          SET_COUNT CtrHigh
          SNAP 16,20
          SET_CSR CsrRun
          WAIT ResetLoops
          SNAP 24,28
          mov     #3,r0         /* no reset occurred before the bound */
          bra StoreEnd
           nop
Reentered:
          mov.l   ExpEvt,r1
          mov.l   @r1,r0
          mov.l   r0,@(52,r8)
          SNAP 24,28            /* retained state read before clearing TME/WOVF */
          WAIT TimedLoops
          SNAP 40,44            /* the retained clock still increments after reset */
          SET_CSR CsrStop
          SNAP 32,36
          mov     #2,r0         /* did return to reset vector, scratch persists in QEMU */
          bra StoreEnd
           nop
        .else
          .error "unknown watchdog fixture CASE"
        .endif
        mov     #1,r0
StoreEnd:
        mov.l   r0,@(4,r8)     /* done marker published last */
done:
        bra     done
         nop

        .if CASE >= 10 && CASE <= 17
          .equ CKS, CASE-10
        .elseif CASE >= 18 && CASE <= 20
          .equ CKS, 5
        .elseif CASE == 22 || CASE == 23
          .equ CKS, 5
        .else
          .equ CKS, 0
        .endif
        .if CASE == 22
          .equ MODE_CONFIG, 0x40
        .elseif CASE == 23
          .equ MODE_CONFIG, 0x60
        .else
          .equ MODE_CONFIG, 0
        .endif
        .balign 4
Hold:           .long 0x500000f0
MaskableHold:   .long 0x400000f0
HoldBLOnly:     .long 0x50000000
Unmask:         .long 0x40000000
ResultAddr:     .long 0xac008c00
Vector:         .long 0xa0001000
Magic:          .long 0x57445434 /* authored test magic WDT4 */
Csr:            .long 0xffc0000c
Ctr:            .long 0xffc00008
Iprb:           .long 0xffd00008
ExpEvt:         .long 0xff000024
CtrInit:        .long 0x00005a83
CsrInit:        .long 0x0000a567 /* no TME; no overflow bits */
CtrNext:        .long 0x00005a2a
CsrNext:        .long 0x0000a505
CtrSwap:        .long 0x0000a541
CsrSwap:        .long 0x00005a22
CtrBit:         .long 0x00005b43
CsrBit:         .long 0x0000a455
        .if CASE == 3 || CASE == 5
WrongWidthValue:.long 0x12345ac9
        .else
WrongWidthValue:.long 0x6789a580
        .endif
CtrStart:       .long 0x00005a35
CtrHigh:        .long 0x00005af8
CsrStop:        .long 0x0000a500 + MODE_CONFIG + CKS
CsrRun:         .long 0x0000a580 + MODE_CONFIG + CKS
        .if CASE == 19
Priority:       .long 0x00000000
        .else
Priority:       .long 0x0000f000
        .endif
TimedLoops:     .long LOOPS
HoldLoops:      .long 2*LOOPS
IrqLoops:       .long 8*LOOPS     /* same nominal 196.6us for CASE 18–21 */
ResetLoops:     .long 16*LOOPS
KnownRamP2:     .long 0xac020000
KnownRamP0:     .long 0x10001000
KnownRamMarker: .long 0x12453768
Mmucr:          .long 0xff000010
MmucrSlot1:     .long 0x00000401
Pteh:           .long 0xff000000
Ptel:           .long 0xff000004
Area7Pteh:      .long 0x10000023
Area7Ptel:      .long 0x1fc00134 /* 4KiB V=1, D=1, PR=privileged RW, C=0 */
RamPteh:        .long 0x10001023
RamPtel:        .long 0x0c020134
CsrAlias:       .long 0x1000000c
CtrAlias:       .long 0x10000008

        .org 0x1100
GeneralError:
        mov.l   GenRam,r1
        mov.l   GenEvt,r2
        mov.l   @r2,r3
        mov.l   r3,@(56,r1)
        stc     spc,r0
        mov.l   r0,@(60,r1)
        .if CASE >= 3 && CASE <= 6
          mov.l GenWidthPC,r4
          cmp/eq r4,r0
          bf Unexpected
          mov.l GenAddressError,r4
          cmp/eq r4,r3
          bf Unexpected
          add   #2,r0
          ldc   r0,spc
          rte
           nop
        .endif
Unexpected:
        mov     #0x7f,r0
        mov.l   r0,@(4,r1)
        bra     Unexpected
         nop
        .balign 4
GenRam:          .long 0xac008c00
GenEvt:          .long 0xff000024
        .if CASE >= 3 && CASE <= 6
GenWidthPC:      .long BadWidthAccess
GenAddressError: .long 0x100
        .endif

        .org 0x1400
TlbError:
        mov.l   TlbRam,r1
        mov.l   TlbEvt,r2
        mov.l   @r2,r0
        mov.l   r0,@(56,r1)
        stc     spc,r0
        mov.l   r0,@(60,r1)
        mov     #0x7e,r0
        mov.l   r0,@(4,r1)
        bra TlbError
         nop
        .balign 4
TlbRam: .long 0xac008c00
TlbEvt: .long 0xff000024

        .org 0x1600
/* interrupt-only banked r0..r7; do not alter the normal flow's r8..r15 */
Irq:
        mov.l   IrPtr,r1
        mov.l   @(12,r1),r0
        add     #1,r0
        mov.l   r0,@(12,r1)
        mov     r0,r7
        mov.l   IrEvt,r2
        mov.l   @r2,r0
        mov.l   r0,@(44,r1)
        mov.l   IrCsr,r3
        mov.b   @r3,r0
        extu.b  r0,r0
        mov.l   r0,@(40,r1)
        .if CASE == 20
          mov   r1,r4
          add   #64,r4
          stc   ssr,r0
          mov.l r0,@(8,r4)
        .endif
        .if CASE == 21
          mov     r7,r0
          cmp/eq  #1,r0
          bf      1f
          mov.l   IrClearKeep,r0 /* first overflow: deassert via IOVF clear only */
          bra     2f
           nop
1:
        .endif
        mov.l   IrClearStop,r0
2:
        mov.w   r0,@r3
        mov.b   @r3,r0           /* actual state read back before RTE */
        .rept 8
          nop
        .endr
        rte
         nop
        .balign 4
IrPtr:       .long 0xac008c00
IrEvt:       .long 0xff000028
IrCsr:       .long 0xffc0000c
IrClearStop: .long 0xa500 + CKS
IrClearKeep: .long 0xa580 + CKS
