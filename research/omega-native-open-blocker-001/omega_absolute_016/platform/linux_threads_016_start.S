/* Authored ordinary SH Linux userspace entry and two no-yield peer windows. */
    .text
    .align 2
    .global _start
    .global new_worker
    .global spin_phase
    .type _start,@function
_start:
    mov.l .Lguest,r1
    jsr @r1
     nop
.Linit_park:
    mov #29,r3
    trapa #0x10
    bra .Linit_park
     nop
    .align 2
.Lguest:
    .long guest_main
    .size _start,.-_start

/* C arguments r4=aligned stack top, r5=worker pointer, r6=parent TID slot,
   r7=child TID slot. Linux SH clone uses r4=flags, r5=new SP, r6/r7=TID
   pointers and r0=TLS (unused here). The parent keeps its own stack. */
    .type new_worker,@function
new_worker:
    mov.l r5,@-r4
    mov r4,r5
    mov.l .Lshared,r4
    mov #0,r0
    mov #120,r3
    trapa #0x15
    or r0,r0
    or r0,r0
    or r0,r0
    or r0,r0
    or r0,r0
    tst r0,r0
    bt .Lworker_start
    rts
     nop
.Lworker_start:
    mov.l @r15+,r4
    mov.l .Lworker,r1
    jsr @r1
     nop
    mov r0,r4
    mov #1,r3
    trapa #0x11
.Lworker_park:
    bra .Lworker_park
     nop
    .align 2
.Lshared:
    .long 0x01310f00 /* SHARE VM/FS/files/sighand, THREAD, parent/child set TID, child clear TID */
.Lworker:
    .long thread_main
    .size new_worker,.-new_worker

/* r4 points to four aligned shared words, r5 is role 0 or 1.
   A publishes A1 -> observes B1 -> publishes A2 -> observes B2.
   B observes A1 -> publishes B1 -> observes A2 -> publishes B2.
   Both enter at ordinary user privilege. No trap, call, yield, or MMIO.
   The counters bound the test if the peer never progresses. */
    .type spin_phase,@function
spin_phase:
    tst r5,r5
    bf .Lrole_b
    mov #1,r0
    mov.l r0,@r4
    mov.l .Llimit,r1
.La_wait_b1:
    mov.l @(4,r4),r2
    tst r2,r2
    bf .La_reply
    dt r1
    bf .La_wait_b1
    bra .Lfailed
     nop
.La_reply:
    mov.l r0,@(8,r4)
    mov.l .Llimit,r1
.La_wait_b2:
    mov.l @(12,r4),r2
    tst r2,r2
    bf .Lcomplete
    dt r1
    bf .La_wait_b2
    bra .Lfailed
     nop
.Lrole_b:
    mov.l .Llimit,r1
.Lb_wait_a1:
    mov.l @r4,r2
    tst r2,r2
    bf .Lb_reply
    dt r1
    bf .Lb_wait_a1
    bra .Lfailed
     nop
.Lb_reply:
    mov #1,r0
    mov.l r0,@(4,r4)
    mov.l .Llimit,r1
.Lb_wait_a2:
    mov.l @(8,r4),r2
    tst r2,r2
    bf .Lb_finish
    dt r1
    bf .Lb_wait_a2
    bra .Lfailed
     nop
.Lb_finish:
    mov.l r0,@(12,r4)
.Lcomplete:
    rts
     mov #1,r0
.Lfailed:
    rts
     mov #0,r0
    .size spin_phase,.-spin_phase
    .align 2
.Llimit:
    .long 80000000

    .section .note.GNU-stack,"",@progbits
