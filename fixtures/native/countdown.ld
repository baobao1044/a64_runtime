/* SPDX-License-Identifier: CC0-1.0 */
ENTRY(_start)
PHDRS { text PT_LOAD FLAGS(5); }
SECTIONS {
    . = 0x400000;
    .text : { *(.text .text.*) } :text
    /DISCARD/ : { *(.comment) *(.note*) }
}