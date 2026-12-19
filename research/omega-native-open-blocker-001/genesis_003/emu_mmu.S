/* SPDX-License-Identifier: MIT
 * Standalone SH-4 architecture controls for QEMU R2D.
 * No OEM code, board responses or emulated OS services are present.
 */
        .text
        .global _start
        .macro serialise
          .rept 8
            nop
          .endr
        .endm
_start:
        mov.l   BootSR,r0
        ldc     r0,sr
        mov.l   VecBase,r0
        ldc     r0,vbr
        mov.l   Result,r8
        mov.l   Ident,r0
        mov.l   r0,@r8
        mov.l   P2DataA,r9
        mov.l   P2DataB,r10
        mov.l   WordA,r0
        mov.l   r0,@r9
        mov.l   WordB,r0
        mov.l   r0,@r10
        mov.l   MMUBase,r12
        mov     #4,r0            /* TI clears prior address entries */
        mov.l   r0,@(16,r12)
        mov     #0,r0
        mov.l   r0,@(52,r12)      /* PTEA: ordinary SDRAM/flash, no PCMCIA mode */
        serialise

        .if CASE == 4
        mov     #0,r0            /* explicit AT=0 baseline, no LDTLB */
        mov.l   r0,@(16,r12)
        .else
        mov.l   PTE_A,r0
        mov.l   r0,@r12
        mov.l   PTEL_A,r0
        mov.l   r0,@(4,r12)
        mov     #0,r0            /* select UTLB entry 0 while translation disabled */
        mov.l   r0,@(16,r12)
        serialise
        ldtlb
        serialise
        .endif

        .if CASE == 1
        mov.l   UrC3,r0
        mov.l   r0,@(16,r12)
        mov.l   PTE_B,r0
        mov.l   r0,@r12
        mov.l   PTEL_B,r0
        mov.l   r0,@(4,r12)
        serialise
        ldtlb
        serialise
        .elseif CASE == 6 || CASE == 7
        mov.l   UrC3,r0
        mov.l   r0,@(16,r12)
        mov.l   PTE_CODE,r0
        mov.l   r0,@r12
        mov.l   PTEL_CODE,r0
        mov.l   r0,@(4,r12)
        serialise
        ldtlb
        serialise
        .endif

        .if CASE == 4
        nop
        .else
        mov     #1,r0            /* AT=1, SV=0: ASID on privileged P0 data */
        mov.l   r0,@(16,r12)
        serialise
        .endif
        mov.l   @(16,r12),r0
        mov.l   r0,@(8,r8)

        mov.l   P1DataA,r1
        mov.l   @r1,r0
        mov.l   r0,@(12,r8)      /* direct aliases unaffected by AT */
        mov.l   @r9,r0
        mov.l   r0,@(16,r8)
        mov.l   @r10,r0
        mov.l   r0,@(20,r8)

        .if CASE == 1
        mov.l   PTE_A,r0
        mov.l   r0,@r12
        serialise
        mov.l   VirtData,r1
        mov.l   @r1,r0
        mov.l   r0,@(24,r8)
        mov.l   @r1,r0
        mov.l   r0,@(28,r8)
        mov.l   PTE_B,r0
        mov.l   r0,@r12
        serialise
        mov.l   @r1,r0
        mov.l   r0,@(32,r8)
        mov.l   @r1,r0
        mov.l   r0,@(36,r8)
        mov.l   PTE_A,r0
        mov.l   r0,@r12
        serialise
        mov.l   @r1,r0
        mov.l   r0,@(40,r8)
        .elseif CASE == 2
        mov.l   VirtData,r1
        mov.l   @r1,r0         /* correct ASID first */
        mov.l   r0,@(24,r8)
        mov.l   PTE_MISS,r0
        mov.l   r0,@r12
        serialise
mmu_fault:
        mov.l   @r1,r0         /* same virtual address, missing ASID */
        mov.l   r0,@(28,r8)
        .elseif CASE == 3
        mov.l   VirtData,r1
        mov.l   @r1,r0
        mov.l   r0,@(24,r8)
        mov.l   VirtNext,r1
mmu_fault:
        mov.l   @r1,r0         /* same ASID, next page not loaded */
        mov.l   r0,@(28,r8)
        .elseif CASE == 4
        mov.l   PhysDataA,r1
        mov.l   @r1,r0         /* P0 direct alias when AT=0 */
        mov.l   r0,@(24,r8)
        .elseif CASE == 5
        mov.l   VirtData,r1
        mov.l   @r1,r0
        mov.l   r0,@(24,r8)
        mov     #5,r0          /* invalidate all TLB entries, keep AT on */
        mov.l   r0,@(16,r12)
        serialise
mmu_fault:
        mov.l   @r1,r0
        mov.l   r0,@(28,r8)
        .elseif CASE == 6 || CASE == 7
        mov.l   UserEntry,r0
        ldc     r0,spc
        mov     #0,r0
        or      #0xf0,r0       /* MD=RB=BL=0, ordinary authored user-mode case */
        ldc     r0,ssr
        rte
         nop
        .elseif CASE == 9
        mov.l   VirtData,r1      /* own 1 KiB SH=1 page; both reads stay inside it */
        mov.l   @r1,r0
        mov.l   r0,@(24,r8)
        mov.l   PTE_MISS,r0    /* original ASID no longer selected; SH=1 still matches */
        mov.l   r0,@r12
        serialise
        mov.l   @r1,r0
        mov.l   r0,@(28,r8)
        .elseif CASE == 8
        mov.l   VirtData,r1
        mov.l   @r1,r0
        mov.l   r0,@(24,r8)
        mov.l   WordB,r0
mmu_fault:
        mov.l   r0,@r1         /* own valid entry with D=0: initial-page-write trap */
        mov.l   @r9,r0
        mov.l   r0,@(28,r8)
        .else
          .error "select CASE 1 through 9"
        .endif

        mov     #1,r0
        mov.l   r0,@(4,r8)      /* main returned through its no-exception path */
idle:
        bra     idle
         nop

        .balign 4
BootSR:    .long 0x400000f0
VecBase:   .long 0xa0001000
Result:    .long 0xac008000
Ident:     .long 0x47334d4d
        .if CASE == 9
P2DataA:   .long 0xac020824
P1DataA:   .long 0x8c020824
        .else
P2DataA:   .long 0xac020024
P1DataA:   .long 0x8c020024
        .endif
P2DataB:   .long 0xac021024
PhysDataA: .long 0x0c020024
WordA:     .long 0x11335577
WordB:     .long 0x22446688
MMUBase:   .long 0xff000000
UrC3:      .long 0x00000c00
        .if CASE == 9
PTE_A:     .long 0x00405831      /* 1 KiB aligned VPN + ASID 0x31 */
PTE_MISS:  .long 0x00405833
        .else
PTE_A:     .long 0x00404031      /* VPN + ASID 0x31 */
PTE_MISS:  .long 0x00404033      /* missing ASID tested only in CASE 2 */
        .endif
PTE_B:     .long 0x00404032      /* same VPN, ASID 0x32 */
PTE_CODE:  .long 0x04406031      /* distinct 4 KiB user code page */
        .if CASE == 6 || CASE == 7
PTEL_A:    .long 0x0c020174      /* V=1, PR=3, SZ0=1, D=1, C=0, SH=0 */
        .elseif CASE == 8
PTEL_A:    .long 0x0c020130      /* V=1, PR=1, SZ0=1, D=0 */
        .elseif CASE == 9
PTEL_A:    .long 0x0c02094a      /* V=1, PR=2, 1 KiB, SH=1, C=1, D=0 */
        .else
PTEL_A:    .long 0x0c020134      /* V=1, PR=1, SZ0=1, D=1 */
        .endif
PTEL_B:    .long 0x0c021134
PTEL_CODE: .long 0x00002150      /* V=1, PR=2, SZ0=1: read/execute user flash */
        .if CASE == 9
VirtData:  .long 0x00405824
        .else
VirtData:  .long 0x00404024
        .endif
VirtNext:  .long 0x00405024
        .if CASE == 6
UserEntry: .long 0x04406500
        .else
UserEntry: .long 0x04407500
        .endif

        .org    0x1100
        mov     #1,r7           /* VBR+0x100, general exception */
        bra     inspect
         nop
        .org    0x1400
        mov     #4,r7           /* VBR+0x400, MMU miss */
        bra     inspect
         nop
        .org    0x1600
        mov     #6,r7
        bra     inspect
         nop

inspect:
        mov.l   HandlerResult,r1
        mov.l   HandlerMMU,r2
        mov.l   @(36,r2),r0     /* EXPEVT */
        mov.l   r0,@(44,r1)
        mov.l   @(12,r2),r0     /* TEA */
        mov.l   r0,@(48,r1)
        stc     spc,r0
        mov.l   r0,@(52,r1)
        stc     ssr,r0
        mov.l   r0,@(56,r1)
        mov.l   r7,@(60,r1)
        add     #32,r1
        mov.l   @r2,r0          /* PTEH at exception */
        mov.l   r0,@(32,r1)
        stc     r4_bank,r0      /* original bank0 value in user positive case */
        mov.l   r0,@(36,r1)
        mov.l   HandlerDataA,r2
        mov.l   @r2,r0          /* physical verification after initial write */
        mov.l   r0,@(40,r1)
        add     #-32,r1
        mov     #2,r0
        mov.l   r0,@(4,r1)
handler_idle:
        bra     handler_idle
         nop
        .balign 4
HandlerResult: .long 0xac008000
HandlerMMU:    .long 0xff000000
HandlerDataA:  .long 0xac020024

        .org    0x2500
user_code:
        mov.l   UserData,r1
        mov.l   @r1,r4          /* verify actual user fetch AND translated read */
        trapa   #0x23           /* benign observer: normal software trap for own fixture */
        bra     user_code
         nop
        .balign 4
UserData:      .long 0x00404024
