/* Owned static loader fixture: one exact RX segment, no PT_TLS. */
ENTRY(read_tls_u32)
PHDRS { text PT_LOAD FLAGS(5); }
SECTIONS {
    . = 0x420000;
    .text : { *(.text .text.*) } :text
    /DISCARD/ : { *(.comment) *(.note*) }
}
