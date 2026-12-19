/* Standalone SH-4 R2D diagnostic. No OEM code, media, mappings or responses. */
.section .text,"ax"
.global _start
_start:
    mov.l scratch,r8
    mov.l began,r0
    mov.l r0,@r8
    mov.l target,r1
.if CASE == 0
    mov.l @r1,r2
    mov.l r2,@(4,r8)
.elseif CASE == 1
    mov #8,r0
    mov.l r0,@r1
    mov.l @r1,r2
    mov.l r2,@(4,r8)
    mov #9,r0
    mov.l r0,@r1
    mov.l @r1,r2
    mov.l r2,@(8,r8)
.elseif CASE == 2
    mov #13,r0
    mov.l r0,@r1
.elseif CASE == 3
    mov.l @r1,r2
    mov.l r2,@(4,r8)
.elseif CASE == 4
    mov #13,r0
    mov.l r0,@r1
    mov.l @r1,r2
    mov.l r2,@(4,r8)
.elseif CASE == 5
    mov.w key,r0
    mov.w r0,@r1
.elseif CASE == 6
    mov.w key,r0
    mov.w r0,@r1
.elseif CASE == 7
    mov.l @r1,r2
    mov.l r2,@(4,r8)
.else
    .err
.endif
    mov.l finished,r0
    mov.l r0,@(12,r8)
spin:
    bra spin
    nop
.align 2
scratch: .long 0xac003000
began: .long 0x534e4742
finished: .long 0x454e4f44
target:
.if CASE == 0
    .long 0xff000010
.elseif CASE == 1
    .long 0xff800000
.elseif CASE == 2 || CASE == 3 || CASE == 4
    .long 0xff000034
.elseif CASE == 5
    .long 0xffc0000c
.elseif CASE == 6
    .long 0xffc00008
.elseif CASE == 7
    .long 0xff80000c
.endif
key:
.if CASE == 5
    .word 0xa500
.elseif CASE == 6
    .word 0x5a00
.endif
