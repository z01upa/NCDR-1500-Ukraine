/* SPDX-License-Identifier: MIT */
OUTPUT_ARCH(sh)
ENTRY(_start)
SECTIONS {
  . = 0xa0000000;
  .text : { KEEP(*(.text.start)) *(.text .text.*) *(.rodata .rodata.*) }
  .data : { *(.data .data.*) }
  .bss : { *(.bss .bss.* COMMON) }
  /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) }
  ASSERT(SIZEOF(.data) == 0 && SIZEOF(.bss) == 0, "guest requires no prematerialized data")
}
