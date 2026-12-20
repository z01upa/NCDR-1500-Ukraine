/* SH7751R functional PCMCIA assistance metadata, no translation or external I/O.
   V=0 on every entry. All register accesses are documented longwords.
   DIRECT=1 is run only on a build with verified PTEA readback support. */
.section .text,"ax"
.macro serialise
    .rept 8
      nop
    .endr
.endm
.global _start
_start:
    mov.l result,r8
    mov.l ptea,r1
    mov.l mmucr,r2
    mov.l ptel,r3
    mov.l utlb2,r4
    mov.l itlb2,r5
    mov.l selected,r6
    mov #0,r7
    mov.l r7,@r3
    mov.l pteh,r0
    mov.l r7,@r0
    mov.l magic,r0
    mov.l r0,@r8
    add #4,r8
    mov #16,r9
loop:
    mov.l r6,@r2          /* URC=7, AT=0; select an invalid UTLB entry */
    mov.l r7,@r1          /* nibble containing independent TC and SA */
    serialise
    ldtlb
    serialise
    mov r7,r0
    xor #15,r0
    mov.l r0,@r1          /* change current PTEA after LDTLB */
.if DIRECT
    mov.l @r1,r0          /* value of the current, not captured, nibble */
    and #15,r0
.else
    mov #-1,r0            /* sentinel: unsupported baseline read NOT attempted */
.endif
    mov.l r0,@r8
    add #4,r8
    mov.l @r4,r0          /* UTLB array 2 entry 7, captured BEFORE change */
    and #15,r0
    mov.l r0,@r8
    add #4,r8
    mov.l r7,@r5          /* independent ITLB array 2 entry 2 write/read */
    mov.l @r5,r0
    and #15,r0
    mov.l r0,@r8
    add #4,r8
    add #1,r7
    dt r9
    bf loop
    mov.l done,r0
    mov.l r0,@r8
hold:
    bra hold
    nop
.align 2
result: .long 0xac008000
ptea: .long 0xff000034
mmucr: .long 0xff000010
pteh: .long 0xff000000
ptel: .long 0xff000004
utlb2: .long 0xf7800700
itlb2: .long 0xf3800200
selected: .long 0x00001c00
magic: .long 0x21214d4d
done: .long 0x21444e45
