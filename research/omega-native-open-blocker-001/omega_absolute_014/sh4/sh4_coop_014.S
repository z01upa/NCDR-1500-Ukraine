/* SPDX-License-Identifier: MIT
 * Cooperative integer-only SH-4 contexts for a freestanding application.
 * Only ordinary application-owned stacks are supported. No interrupts, FPU,
 * privileged state, external input, operating-system state or preemption.
 */
    .text
    .align 2
    .global sh4_coop_init_014
    .type sh4_coop_init_014,@function
/* void sh4_coop_init_014(uint32_t **saved, uint32_t *top, void (*entry)(void));
 * r4 points to a private slot; r5 is the aligned exclusive stack top;
 * r6 is a trusted no-return entry. The caller owns both memory and lifetime. */
sh4_coop_init_014:
    mov.l r6,@-r5
    mov #0,r0
    .rept 7
    mov.l r0,@-r5
    .endr
    rts
      mov.l r5,@r4
    .size sh4_coop_init_014,.-sh4_coop_init_014

    .align 2
    .global sh4_coop_swap_014
    .type sh4_coop_swap_014,@function
/* void sh4_coop_swap_014(uint32_t **outgoing, uint32_t *incoming);
 * Call only at a normal integer-only function boundary. Every incoming
 * frame was saved by swap or constructed by init in this application.
 * Frame words in increasing address order: r8 ... r14, then PR. */
sh4_coop_swap_014:
    sts.l pr,@-r15
    mov.l r14,@-r15
    mov.l r13,@-r15
    mov.l r12,@-r15
    mov.l r11,@-r15
    mov.l r10,@-r15
    mov.l r9,@-r15
    mov.l r8,@-r15
    mov.l r15,@r4
    mov r5,r15
    mov.l @r15+,r8
    mov.l @r15+,r9
    mov.l @r15+,r10
    mov.l @r15+,r11
    mov.l @r15+,r12
    mov.l @r15+,r13
    mov.l @r15+,r14
    mov.l @r15,r0
    lds r0,pr
    rts
      add #4,r15
    .size sh4_coop_swap_014,.-sh4_coop_swap_014
