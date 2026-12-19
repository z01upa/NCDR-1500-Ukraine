/* SPDX-License-Identifier: MIT
 * Standalone SH-4 TMU0/INTC control. No OEM, external bus, or OS state.
 * CASE 1: enabled, priority 4 > mask 3
 * CASE 2: enabled, priority 4 == mask 4
 * CASE 3: UNIE=0 despite priority 4 > mask 3
 * CASE 4: priority 0, mask 0
 * CASE 5: priority 4 > mask 3, SR.BL held, then released
 * CASE 6: priority 4 below mask 5
 * CASE 7: priority 4, full interrupt mask 15
 */
        .text
        .global _start
_start:
        mov.l   Hold,r0
        ldc     r0,sr          /* keep interrupts masked while configuring */
        mov.l   BaseVec,r0
        ldc     r0,vbr
        mov.l   Receipt,r8
        mov.l   Id,r0
        mov.l   r0,@r8
        mov.l   Tstr,r9
        mov.l   Tcor,r10
        mov.l   Tcnt,r11
        mov.l   Tcr,r12
        mov     #0,r0
        mov.b   r0,@r9         /* stop channel */
        mov.w   r0,@r12        /* clear UNF, do not assert an IRQ yourself */
        mov.l   PriorityReg,r1
        mov.l   PriorityValue,r0
        mov.w   r0,@r1
        mov.w   @r1,r0
        extu.w  r0,r0
        mov.l   r0,@(8,r8)    /* confirm IPRA landed */
        mov.l   Reload,r0
        mov.l   r0,@r10       /* long reload, distinguish from initial count */
        mov     #63,r0        /* start at 63; any later TCNT >63 proves a reload */
        mov.l   r0,@r11
        mov     #CFG_UNIE,r0
        mov.w   r0,@r12
        mov     #1,r0
        mov.b   r0,@r9
        mov.l   RunSR,r0
        ldc     r0,sr

        mov.l   Count,r13
        .balign 4
phase1:
        /* Poll for a bounded time (does not itself deliver an IRQ). */
        dt      r13
        bf/s    phase1
         nop
phase1_ended:
        mov.w   @r12,r0
        extu.w  r0,r0
        mov.l   r0,@(12,r8)
        mov.l   @(16,r8),r0   /* handler count, still zero if masked/no UNIE */
        mov.l   r0,@(20,r8)
        mov.l   @r11,r0
        mov.l   r0,@(44,r8)   /* separate empirical counter test, even with UNIE off */
        .if CASE == 5
        mov.l   Release,r0
        ldc     r0,sr          /* real IRQ should arrive from the already latched UNF */
        mov.l   Count,r13
        .balign 4
phase2:
        dt      r13
        bf/s    phase2
         nop
        .endif
        mov.l   Hold,r0
        ldc     r0,sr
        mov.w   @r12,r0
        extu.w  r0,r0
        mov.l   r0,@(24,r8)   /* UNF removed by actual handler in enabled cases */
        mov     #0,r0
        mov.b   r0,@r9
        mov     #1,r0
        mov.l   r0,@(4,r8)    /* main completed, including after RTE if interrupted */
done:
        bra     done
         nop

        .balign 4
Hold:          .long 0x500000f0
BaseVec:       .long 0xa0001000
Receipt:       .long 0xac008000
Id:            .long 0x4733544d
Tstr:          .long 0xffd80004
Tcor:          .long 0xffd80008
Tcnt:          .long 0xffd8000c
Tcr:           .long 0xffd80010
PriorityReg:   .long 0xffd00004
        .if CASE == 4
PriorityValue: .long 0
        .else
PriorityValue: .long 0x4000
        .endif
        .if CASE == 3
          .equ CFG_UNIE,0x00
        .else
          .equ CFG_UNIE,0x20
        .endif
        .if CASE == 2
RunSR:         .long 0x40000040
        .elseif CASE == 4
RunSR:         .long 0x40000000
        .elseif CASE == 5
RunSR:         .long 0x50000030
        .elseif CASE == 6
RunSR:         .long 0x40000050
        .elseif CASE == 7
RunSR:         .long 0x400000f0
        .else
RunSR:         .long 0x40000030
        .endif
Release:       .long 0x40000030
Count:         .long 2048
Reload:        .long 0x3000

        .org    0x1100
        mov.l   GeneralResult,r1
        mov     #0x11,r0       /* unmistakable failure marker */
        mov.l   r0,@(4,r1)
unexpected:
        bra     unexpected
         nop
        .balign 4
GeneralResult: .long 0xac008000

        .org    0x1600
        mov.l   IrqResult,r1
        mov.l   @(16,r1),r0
        add     #1,r0
        mov.l   r0,@(16,r1)
        mov.l   EventReg,r2
        mov.l   @r2,r0
        mov.l   r0,@(28,r1)   /* true INTEVT at VBR+0x600 */
        stc     ssr,r0
        mov.l   r0,@(32,r1)
        stc     vbr,r0
        mov.l   r0,@(36,r1)
        mov.l   IrqTcr,r2
        mov.w   @r2,r0
        extu.w  r0,r0
        mov.l   r0,@(40,r1)   /* UNF latched on interrupt entry */
        mov.l   IrqTstr,r3
        mov     #0,r0
        mov.b   r0,@r3        /* stop timer, clear UNF, retain UNIE */
        mov     #0x20,r0
        mov.w   r0,@r2
        mov.w   @r2,r0        /* read back acknowledgement before returning */
        .rept 32
          nop
        .endr
        rte
         nop
        .balign 4
IrqResult: .long 0xac008000
EventReg:  .long 0xff000028
IrqTcr:    .long 0xffd80010
IrqTstr:   .long 0xffd80004
