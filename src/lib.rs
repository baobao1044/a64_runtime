pub mod apk;
pub mod apk_exec_probe;
pub mod apk_label;
pub mod arsc_label;
pub mod axml_layout;
pub mod decode;
pub mod dex;
pub mod dex_vm;
pub mod elf;
pub mod elf_exec;
mod emit;
pub mod lifecycle;
pub mod lifecycle_vm;
pub mod manifest;
pub mod native;
pub mod reference;
pub mod text_frame;
pub mod ui_assets;
pub mod ui_preview;
pub mod ui_vm;

/// Restricted v0 intermediate representation: one guest register, x0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Mov(u64),
    Add(u64),
    Sub(u64),
    Cbnz(usize),
    Ret,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunError {
    Budget,
    InvalidProgram,
    UnsupportedHost,
    NativeFailure,
}

impl core::fmt::Display for RunError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Budget => write!(f, "guest instruction budget exhausted"),
            Self::InvalidProgram => write!(f, "invalid guest program"),
            Self::UnsupportedHost => write!(f, "native backend requires Windows x86-64"),
            Self::NativeFailure => write!(f, "native backend execution failed"),
        }
    }
}

impl std::error::Error for RunError {}

pub mod guest_cpu;

pub mod guest_mem;

pub mod guest_decode;

pub mod guest_machine;

pub mod guest_loader;

pub mod apk_inventory;

pub mod guest_block;

mod guest_block_emit;

pub mod guest_hybrid;

pub mod deflate;

pub mod elf_jni_map;

pub mod elf_symbols;

pub mod jni_smoke;

pub mod jni_env_smoke;

pub mod guest_cache;
pub mod guest_dbt;

pub mod preferences;

pub mod preferences_vm;

pub mod persistent_app;

pub mod event_scheduler;

pub mod split_set;

pub mod heartbeat_vm;

pub mod app_heartbeat;

pub mod activity_session;
pub mod allocation_import_exec;
pub mod apk_v2;
pub mod apk_v2_crypto;
pub mod apk_v2_digest;
pub mod apk_v3;
pub mod classpath;
mod click_generic_vm;
mod click_vm;
pub mod dex_decode;
pub mod dex_scalar_cfg;
pub mod elf_dynlink;
pub mod elf_import;
pub mod elf_import_map;
pub mod elf_relative;
pub mod elf_relative_map;
pub mod elf_tls;
pub mod function_import_exec;
pub mod guest_arena;
pub mod guest_c_abi;
pub mod guest_gles_bridge;
pub mod import_exec;
pub mod linked_dex;
pub mod loopback_broker;
mod loopback_os;
mod loopback_vm;
pub mod memcpy_import_exec;
pub mod relative_exec;
pub mod signed_assets;
pub mod signed_click;
pub mod signed_click_arg_jni;
pub mod signed_click_general;
pub mod signed_click_jni;
pub mod signed_code;
pub mod signed_jni_plt;
pub mod signed_loopback;
pub mod signed_ui_jni;
pub mod tls_exec;
pub mod verified_splits;

mod http_guest_dex;
mod http_guest_transport;
pub mod signed_http_guest;
pub mod verified_v3;

pub mod private_service_lifecycle;
pub mod private_service_worker;

pub mod binder_activity_vm;
pub mod binder_activity_worker;
pub mod binder_callback_worker;
pub mod binder_connection_vm;
pub mod binder_guest_parcel;
pub mod binder_on_transact_vm;
pub mod binder_parcel;
pub mod binder_round_trip_vm;
pub mod binder_service_vm;
pub mod binder_ui_activity_vm;
pub mod binder_ui_worker;
pub mod bionic_jni_bridge;
mod portable_dex_link;
pub mod portable_dex_vm;
pub mod portable_dex_worker;
pub mod portable_nested_v1;
pub mod portable_input_worker;
mod portable_resource_int_format;
