/* SPDX-License-Identifier: MIT
 * Author-only R2D-PLUS control. QEMU's public CompactFlash IDE and FPGA
 * are the only external devices accessed. No disk/OEM/OS input.
 * The option byte in flash varies one test case, never device replies.
 */
        .text
        .global _start
_start:
        mov.l   Hold,r0
        ldc     r0,sr
        mov.l   Vectors,r0
        ldc     r0,vbr
        mov.l   Receipts,r8
        mov.l   Taskfile,r10
        mov.l   Control,r11
        mov.l   FpgaMask,r12
        mov.l   Work,r13
        mov.l   Magic,r0
        mov.l   r0,@r8
        mov.l   CaseByte,r1
        mov.b   @r1,r0
        extu.b  r0,r9
        mov.l   r9,@(8,r8)
        mov     #0,r0
        mov.l   r0,@(28,r8) /* guest-owned handler count */
        mov.l   r0,@(36,r8) /* guest-owned command count */
        mov.l   r0,@(44,r8) /* guest-owned primary read count */
        mov     r9,r0
        cmp/eq  #3,r0
        bf      device_irq_allowed
        mov     #2,r0      /* nIEN, unrelated to CPU mask */
        bra     device_irq_configured
         nop
device_irq_allowed:
        mov     #0,r0
device_irq_configured:
        mov.l   r0,@(60,r8)
        mov.b   r0,@r11
        mov     #0xa0,r0   /* unit 0 */
        mov.b   r0,@(12,r10)
        mov.l   MaskCF,r1
        mov     r9,r0
        cmp/eq  #1,r0
        bt      wrong_fpga_bit
        cmp/eq  #2,r0
        bf      write_mask
wrong_fpga_bit:
        mov.l   MaskCardDetect,r1
write_mask:
        mov.w   r1,@r12
        mov.w   @r12,r0
        extu.w  r0,r0
        mov.l   r0,@(12,r8)
        bsr     wait_alt
         nop
        mov.l   r0,@(16,r8)
        mov.b   @(8,r10),r0
        extu.b  r0,r2
        mov.b   @(10,r10),r0
        extu.b  r0,r0
        shll8   r0
        or      r2,r0
        mov.l   r0,@(20,r8)
        mov.l   Signature,r1
        cmp/eq  r1,r0
        bf      no_packet_device
        mov.l   Running,r0
        ldc     r0,sr
        mov     #1,r0
        mov.l   r0,@(36,r8)
        mov     #0xa1,r0   /* IDENTIFY PACKET DEVICE (no sector operation) */
        mov.b   r0,@(14,r10)
        bsr     wait_alt
         nop
        mov.l   r0,@(32,r8)
        and     #0x89,r0
        cmp/eq  #8,r0
        bf      no_payload
        bsr     delay
         nop
        mov.l   @(28,r8),r0
        mov.l   r0,@(24,r8)
        /* The FPGA is 16-bit; explicitly record only its ordinary mask word. */
        mov.w   @r12,r0
        extu.w  r0,r0
        mov.l   r0,@(56,r8)
        mov     r9,r0
        cmp/eq  #2,r0
        bf      after_unmask
        mov.l   MaskCF,r1
        mov.w   r1,@r12 /* same outstanding command, no new device request */
after_unmask:
        bsr     delay
         nop
        mov.w   @r12,r0
        extu.w  r0,r0
        mov.l   r0,@(48,r8)
        mov.b   @r11,r0
        extu.b  r0,r0
        mov     r8,r1
        add     #64,r1
        mov.l   r0,@r1
        and     #0x89,r0
        cmp/eq  #8,r0
        bf      no_payload
        mov     #0,r0
        mov.w   r0,@r12   /* quiet before normal polled transfer */
        mov.l   Hold,r0
        ldc     r0,sr
        mov.l   WordCount,r4
        mov     r4,r3
words:
        mov.w   @r10,r0
        mov.w   r0,@r13
        add     #2,r13
        dt      r3
        bf      words
        mov.l   r4,@(40,r8)
        mov.b   @r11,r0
        extu.b  r0,r0
        mov.l   r0,@(52,r8)
        mov     #1,r0
        bra     finish
         nop
no_packet_device:
        mov     #2,r0
        bra     finish
         nop
no_payload:
        mov     #3,r0
finish:
        mov.l   r0,@(4,r8)
idle:
        bra     idle
         nop

wait_alt:
        mov.l   Poll,r3
spin:
        mov.b   @r11,r0
        extu.b  r0,r0
        tst     #0x80,r0
        bt      read_ready
        dt      r3
        bf      spin
        mov     #-1,r0
read_ready:
        rts
         nop

delay:
        mov.l   Bounded,r3
loop:
        dt      r3
        bf      loop
        rts
         nop

        .balign 4
Hold:           .long 0x500000f0
Running:        .long 0x40000000
Vectors:        .long 0xa0001000
Receipts:       .long 0xac008000
Taskfile:       .long 0xb4001000
Control:        .long 0xb400080c
FpgaMask:       .long 0xa4000000
Work:           .long 0xac008100
Magic:          .long 0x71494643
Signature:      .long 0xeb14
MaskCF:         .long 0x0200
MaskCardDetect: .long 0x0100
WordCount:      .long 256
Poll:           .long 16384
Bounded:        .long 256
CaseByte:       .long 0xa0000800

        .org    0x800
        .byte   0 /* the only varied authored byte */

        .org    0x1100
        mov.l   FailureReceipt,r1
        mov     #4,r0
        mov.l   r0,@(4,r1)
unexpected:
        bra     unexpected
         nop
        .balign 4
FailureReceipt: .long 0xac008000

        .org    0x1600
irq:
        mov.l   IrqReceipt,r1
        mov.l   @(28,r1),r0
        add     #1,r0
        mov.l   r0,@(28,r1)
        cmp/eq  #1,r0
        bt      first_irq
        cmp/eq  #2,r0
        bt      second_irq
        bra     unexpected_irq
         nop
second_irq:
        mov     r1,r3
        add     #64,r3
        mov.l   IrqEvent,r2
        mov.l   @r2,r0
        mov.l   r0,@(12,r3)
        mov.l   IrqAlt,r2
        mov.b   @r2,r0
        extu.b  r0,r0
        mov.l   r0,@(16,r3)
        bra     primary
         nop
first_irq:
        mov     r1,r3
        add     #64,r3
        mov.l   IrqEvent,r2
        mov.l   @r2,r0
        mov.l   r0,@(4,r3)
        mov.l   IrqAlt,r2
        mov.b   @r2,r0
        extu.b  r0,r0
        mov.l   r0,@(8,r3)
        mov.l   @(8,r1),r0
        cmp/eq  #4,r0     /* alt-only first handler: do not ack */
        bt      resume
primary:
        mov.l   IrqStatus,r2
        mov.b   @r2,r0
        extu.b  r0,r0
        mov.l   r0,@(20,r3)
        mov.l   @(44,r1),r0
        add     #1,r0
        mov.l   r0,@(44,r1)
resume:
        rte
         nop
unexpected_irq:
        mov     #5,r0
        mov.l   r0,@(4,r1)
irq_idle:
        bra     irq_idle
         nop
        .balign 4
IrqReceipt:     .long 0xac008000
IrqEvent:       .long 0xff000028
IrqAlt:         .long 0xb400080c
IrqStatus:      .long 0xb400100e
