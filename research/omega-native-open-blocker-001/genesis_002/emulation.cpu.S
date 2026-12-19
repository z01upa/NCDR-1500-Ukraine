/* SPDX-License-Identifier: MIT
 * SH-4 CPU exception conformance probe for R2D real reset. Authored; not CE.
 * Boot from flash, install observer vectors, and use RTE into genuine user mode.
 * No platform service, OS response, OEM startup, or kernel object is made.
 */
        .text
        .global _start
_start:
        mov.l   Vbase,r0
        ldc     r0,vbr
        mov.l   User,r0
        ldc     r0,spc
        mov     #0,r0
        or      #0xf0,r0         /* MD=RB=BL=0, mask external interrupts */
        ldc     r0,ssr
        rte
         nop
        .balign 4
Vbase:  .long   0x00001000
User:   .long   0x00000200

        .org    0x200
user_start:
        .if CASE == 1            /* aligned P0 legal fetch */
        mov.l   UserTarget,r1
        jmp     @r1
         nop
        .elseif CASE == 2        /* ordinary software trap control */
trap_insn:
        trapa   #0x19
        .elseif CASE == 3        /* user misaligned data word read control */
        mov.l   UserTarget,r1
read_insn:
        mov.w   @r1,r0
        .else                    /* user instruction-address controls */
        mov.l   UserTarget,r1
        jmp     @r1
         nop
        .endif
fallthrough:
        /* Unexpected return; keep it distinct from the aligned target. */
        mov     #0x1a,r0
        mov.l   UserResult,r1
        mov.l   r0,@(32,r1)
        bra     user_idle
         nop
user_idle:
        bra     user_idle
         nop
        .balign 4
UserTarget:
        .if CASE == 1
        .long   0x00000900
        .elseif CASE == 3
        .long   0x0c003401
        .elseif CASE == 4
        .long   0x00000801
        .elseif CASE == 5
        .long   0xfffffdfd       /* representative CE-style fault target */
        .elseif CASE == 6
        .long   0xfffffdfc       /* aligned P4; separate privilege control */
        .else
        .long   0
        .endif
UserResult:
        .long   0x0c003000

        .org    0x800
        /* If a nonconforming CPU fetches at 0x801, it reaches an ordinary
           TRAPA #0x19 at 0x803. It should instead take the address exception. */
        .byte   0,0x09,0x00,0x19,0xc3,0xfe,0xaf,0x09,0x00
        .org    0x900
legal_landing:
        mov     #2,r0
        mov.l   LegalResult,r1
        mov.l   r0,@(32,r1)
legal_idle:
        bra     legal_idle
         nop
        .balign 4
LegalResult:
        .long   0x0c003000

        .org    0x1100           /* VBR+0x100, general exception */
        mov     #1,r7
        bra     observer
         nop
        .org    0x1400           /* VBR+0x400, TLB miss */
        mov     #4,r7
        bra     observer
         nop
        .org    0x1600
        mov     #6,r7
        bra     observer
         nop

observer:
        mov.l   PhysicalResult,r1
        mov.l   EventReg,r2
        mov.l   @r2,r0
        mov.l   r0,@r1
        mov.l   AddrReg,r2
        mov.l   @r2,r0
        mov.l   r0,@(4,r1)
        mov.l   TrapReg,r2
        mov.l   @r2,r0
        mov.l   r0,@(8,r1)
        stc     spc,r0
        mov.l   r0,@(12,r1)
        stc     ssr,r0
        mov.l   r0,@(16,r1)
        stc     sr,r0
        mov.l   r0,@(20,r1)
        stc     vbr,r0
        mov.l   r0,@(24,r1)
        mov.l   r7,@(28,r1)
        mov     #1,r0
        mov.l   r0,@(32,r1)
observer_idle:
        bra     observer_idle
         nop
        .balign 4
PhysicalResult:
        .long   0xac003000
EventReg:
        .long   0xff000024
AddrReg:
        .long   0xff00000c
TrapReg:
        .long   0xff000020
