/* AArch64 SysV local-exec fixture: private RX code and a TLS template. */
ENTRY(read_tls_u32)
PHDRS {
    code PT_LOAD FLAGS(5);
    data PT_LOAD FLAGS(6);
    tls PT_TLS FLAGS(4);
}
SECTIONS {
    . = 0x430000;
    .text : { *(.text .text.*) } :code
    . = 0x440000;
    .tdata : { *(.tdata .tdata.*) } :data :tls
    .tbss : { *(.tbss .tbss.*) } :data :tls
    /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) }
}
