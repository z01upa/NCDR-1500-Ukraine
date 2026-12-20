/* SPDX-License-Identifier: MIT */
ENTRY(_start)
SECTIONS
{
    . = 0xa0000000;
    .text : { KEEP(*(.text.boot)) *(.text .text.*) *(.rodata .rodata.*) }
    .data : { *(.data .data.*) }
    .bss : { *(.bss .bss.* COMMON) }
    ASSERT(SIZEOF(.data) == 0 && SIZEOF(.bss) == 0, "fixture expects no implicit runtime data")
    /DISCARD/ : { *(.comment .note* .eh_frame*) }
}
