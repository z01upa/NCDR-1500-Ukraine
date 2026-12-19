/* SPDX-License-Identifier: MIT
 * GENESIS 002: original R2D-plus laboratory firmware. Not Siemens or Windows CE.
 * PIO reads from actual QEMU ATAPI backend. No ROM/ISO bytes linked in.
 * R2D bus only: dev=MMIO IDE + shift 1, latch nIEN, poll without an IRQ claim.
 */
        .text
        .global _start
        .balign 2
_start:
        mov.l   L_mmio,r8
        mov.l   L_result,r9
        mov.l   L_buffer,r12
        mov.l   L_magic,r0
        mov.l   r0,@r9
        mov.l   L_lba,r0
        mov.l   r0,@(52,r9)
        mov     #7,r0
        mov.l   r0,@(56,r9)
        mov     #0,r7           /* transfer bytes */
        mov     #0,r11          /* DRQ event count */
        mov.l   L_control,r1
        mov     #2,r0
        mov.b   r0,@r1         /* only disable R2D guest IRQ delivery */
        mov     #0xa0,r0       /* select device 0 */
        mov.b   r0,@(12,r8)
        bsr     wait_not_bsy
         nop
        mov.l   r0,@(4,r9)
        cmp/pz  r0
        bf      bad_packet
        mov.b   @(8,r8),r0
        extu.b  r0,r2
        mov.b   @(10,r8),r0
        extu.b  r0,r0
        shll8   r0
        or      r2,r0
        mov.l   r0,@(8,r9)
        mov     #0,r0          /* Features = PIO; no DMA */
        mov.b   r0,@(2,r8)
        mov.b   r0,@(8,r8)
        mov     #0x38,r0       /* max byte count 0x3800 (7 x 2048) */
        mov.b   r0,@(10,r8)
        mov     #0xa0,r0       /* ATAPI PACKET */
        mov.b   r0,@(14,r8)
        bsr     wait_not_bsy
         nop
        mov.l   r0,@(12,r9)
        cmp/pz  r0
        bf      bad_packet
        and     #9,r0
        cmp/eq  #8,r0          /* DRQ with no ERR */
        bf      bad_packet
        mov.b   @(4,r8),r0
        and     #3,r0
        mov.l   r0,@(16,r9)
        cmp/eq  #1,r0          /* CoD=1, IO=0: accept command packet */
        bf      bad_packet
        mova    L_cdb,r0
        mov     r0,r5
        mov     #6,r4
put_command:
        mov.w   @r5+,r0
        mov.w   r0,@r8
        dt      r4
        bf      put_command
        mov.l   L_length,r6
wait_data:
        bsr     wait_not_bsy
         nop
        mov.l   r0,@(36,r9)
        cmp/pz  r0
        bf      bad_data
        tst     #1,r0
        bf      bad_device
        tst     #8,r0
        bt      last_phase
        mov     r11,r1
        add     #1,r11
        mov.l   r11,@(28,r9)
        tst     r1,r1
        bf      seen_first_status
        mov.l   r0,@(20,r9)
seen_first_status:
        mov.b   @(4,r8),r0
        and     #3,r0
        mov.l   r0,@(24,r9)
        cmp/eq  #2,r0          /* CoD=0, IO=1: data to host */
        bf      bad_data
        mov.b   @(8,r8),r0
        extu.b  r0,r4
        mov.b   @(10,r8),r0
        extu.b  r0,r0
        shll8   r0
        or      r0,r4
        tst     r4,r4
        bt      bad_data
        cmp/hi  r6,r4
        bt      bad_data
        mov     r4,r0
        tst     #1,r0
        bf      bad_data
        sub     r4,r6
        add     r4,r7
        shlr    r4
read_words:
        mov.w   @r8,r0
        mov.w   r0,@r12
        add     #2,r12
        dt      r4
        bf      read_words
        mov.l   r7,@(32,r9)
        bra     wait_data
         nop
last_phase:
        tst     r6,r6
        bf      bad_data
        mov.b   @(4,r8),r0
        and     #3,r0
        cmp/eq  #3,r0          /* CoD=1, IO=1: command complete */
        bf      bad_data
        mov     #1,r13
        bra     finish
         nop
bad_packet:
        mov     #2,r13
        bra     finish
         nop
bad_device:
        mov     #3,r13
        bra     finish
         nop
bad_data:
        mov     #4,r13
finish:
        mov.b   @(4,r8),r0
        and     #3,r0
        mov.l   r0,@(40,r9)
        mov.b   @(2,r8),r0
        extu.b  r0,r0
        mov.l   r0,@(44,r9)
        mov.l   r13,@(48,r9)
        mov.l   L_finish,r0
        mov.l   r0,@(60,r9)
idle:
        bra     idle
         nop
wait_not_bsy:
        mov.l   L_poll,r3
poll:
        mov.b   @(14,r8),r0
        extu.b  r0,r0
        tst     #0x80,r0
        bt      return_status
        dt      r3
        bf      poll
        mov     #-1,r0
return_status:
        rts
         nop

        .balign 4
L_mmio:    .long 0xb4001000
L_control: .long 0xb400080c
L_result:  .long 0xac000000
L_buffer:  .long 0xac001000
L_length:  .long 7*2048
L_magic:   .long 0x32443252
L_lba:     .long START_LBA
L_finish:  .long 0x21444e45
L_poll:    .long 1048576
L_cdb:
        /* MMC READ(10), padded to the 12-byte ATA packet transport. */
        .byte   0x28,0,(START_LBA>>24)&255,(START_LBA>>16)&255
        .byte   (START_LBA>>8)&255,START_LBA&255,0,0,7,0,0,0
