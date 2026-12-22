// Standalone owned diagnostic compiled against the unchanged Wave42 library.
use a64_runtime::bionic_jni_bridge::{BionicJniBridge, BridgeError};
use a64_runtime::elf_dynlink::DynlinkError;

fn main() {
    let path = std::env::args_os().nth(1).expect("expected owned ELF");
    let elf = std::fs::read(path).unwrap();
    let dsos = [("libowned_uniform.so", elf.as_slice())];
    for result in [
        BionicJniBridge::link(&dsos),
        BionicJniBridge::link_with_aapcs64_gl_clear_color(&dsos),
        BionicJniBridge::link_with_aapcs64_gl_clear_color_and_tex_parameter_f(&dsos),
        BionicJniBridge::link_with_aapcs64_sinf(&dsos),
    ] {
        match result {
            Err(BridgeError::Dynlink(DynlinkError::UnresolvedSymbol { name, .. })) =>
                assert_eq!(name, "glUniform1f"),
            _ => panic!("expected exact unsupported GL import in Wave42"),
        }
    }
    println!("BASELINE_UNIFORM_PROOF {{\"unresolved\":\"glUniform1f\",\"mode_count\":4,\"guest_executed\":false}}");
}
