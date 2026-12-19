/* Authored guest: nominal 32-bit PTEA accesses only. No proprietary input. */
        .text
        .global _start
_start:
        mov.l Receipt,r8
        mov.l Ptea,r1
        mov.l Ttb,r2
        mov.l TtbSentinel,r0
        mov.l r0,@r2

        mov     #11,r0
        mov.l   r0,@r1
        mov.l   @r1,r0
        mov.l   r0,@(4,r8)
        mov     #4,r0
        mov.l   r0,@r1
        mov.l   @r1,r0
        mov.l   r0,@(8,r8)
        mov     #0,r0
        mov.l   r0,@r1
        mov.l   @r1,r0
        mov.l   r0,@(12,r8)

        mov.l   @r2,r0
        mov.l   r0,@(16,r8)
        mov.l   Done,r0
        mov.l   r0,@r8          /* Completion marker is published last. */
Loop:
        bra     Loop
         nop
        .balign 4
Receipt:        .long 0xac009000
Ptea:           .long 0xff000034
Ttb:            .long 0xff000008
TtbSentinel:    .long 0x0c020000
Done:           .long 0x50544541
