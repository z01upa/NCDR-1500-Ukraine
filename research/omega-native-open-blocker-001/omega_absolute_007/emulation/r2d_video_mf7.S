/* SPDX-License-Identifier: MIT
 * Authored bare-metal SH-4 control. This is R2D SM501 only, not Siemens DDI.
 * No firmware, optical media, service IDs or manufacturer state is supplied.
 */
        .text
        .global _start
        .balign 2
_start:
        mov.l   L_fb0,r1
        mov.l   L_blue,r2
        mov     #96,r3
fill0:
        mov.l   r2,@r1
        add     #4,r1
        dt      r3
        bf      fill0

        mov.l   L_fb1,r1
        mov.l   L_yellow,r2
        mov     #96,r3
fill1:
        mov.l   r2,@r1
        add     #4,r1
        dt      r3
        bf      fill1

        mov.l   L_fb0,r1
        mov     #-1,r2
        mov.w   r2,@r1          /* white corner locates unpacking order */

        mov.l   L_crt,r8
        mov.l   L_engine,r9
        mov.l   L_which_fb,r0
        mov.l   r0,@(4,r8)      /* CRT_FB_ADDR */
        mov.l   L_crt_stride,r0
        mov.l   r0,@(8,r8)      /* CRT_FB_OFFSET */
        mov.l   L_htot,r0
        mov.l   r0,@(12,r8)     /* CRT_H_TOT */
        mov.l   L_vtot,r0
        mov.l   r0,@(20,r8)     /* CRT_V_TOT */
        mov.l   L_crt_control,r0
        mov.l   r0,@r8          /* SELECT | ENABLE | 16bpp */

        mov.l   L_destination,r0
        mov.l   r0,@(4,r9)      /* x=2, y=3 */
        mov.l   L_size,r0
        mov.l   r0,@(8,r9)      /* 5 by 4 */
        mov.l   L_engine_pitch,r0
        mov.l   r0,@(16,r9)
        mov.l   L_green,r0
        mov.l   r0,@(20,r9)
        mov.l   L_16bit,r0
        mov.l   r0,@(28,r9)
        mov.l   L_base_register,r1
        mov.l   L_base_value,r0
        mov.l   r0,@r1          /* 2D destination base remains fb0 in every case */
        mov.l   L_engine_control,r0
        mov.l   r0,@(12,r9)     /* rectangle fill, with/without Start bit */

        mov.l   L_results,r10
        mov.l   L_id_register,r1
        mov.l   @r1,r0
        mov.l   r0,@r10
        mov.l   @r8,r0
        mov.l   r0,@(4,r10)
        mov.l   @(4,r8),r0
        mov.l   r0,@(8,r10)
        mov.l   @(12,r9),r0
        mov.l   r0,@(12,r10)
        mov.l   L_done,r0
        mov.l   r0,@(16,r10)
idle:
        bra     idle
         nop

        .balign 4
L_fb0:              .long 0xb0001000
L_fb1:              .long 0xb0002000
L_blue:             .long 0x001f001f
L_yellow:           .long 0xffe0ffe0
L_crt:              .long 0xb3e80200
L_engine:           .long 0xb3f00000
L_which_fb:         .long SELECT_FB
L_crt_stride:       .long 0x00200020
L_htot:             .long (31 << 16) | 15
L_vtot:             .long (19 << 16) | 11
L_crt_control:      .long 0x00000305
L_destination:      .long (2 << 16) | 3
L_size:             .long (5 << 16) | 4
L_engine_pitch:     .long (ROW_PITCH << 16) | ROW_PITCH
L_green:            .long 0x07e0
L_16bit:            .long 0x00100000
L_base_register:    .long 0xb3f00044
L_base_value:       .long 0x1000
L_engine_control:   .long START_WORD
L_results:          .long 0xac005000
L_id_register:      .long 0xb3e00060
L_done:             .long 0x5637464d
