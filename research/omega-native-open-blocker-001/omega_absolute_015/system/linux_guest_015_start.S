/* Linux enters this ordinary ELF with its user stack. */
.text
.align 2
.global _start
.type _start, @function
_start:
    mov.l .Lmain,r1
    jsr @r1
     nop
.Lwait:
    bra .Lwait
     nop
.align 2
.Lmain: .long guest_main
.section .note.GNU-stack,"",@progbits
