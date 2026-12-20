//! First-party TextView preview. No general Android framework or UI compositor.
use crate::{apk, arsc_label, dex, lifecycle_vm, manifest, text_frame, ui_vm};

#[derive(Debug)]
pub enum PreviewError {
    Archive(apk::ApkError),
    Manifest(manifest::ManifestError),
    NoLauncher,
    Dex(dex::DexError),
    ClassPath(crate::classpath::ClassPathError),
    Constructor(lifecycle_vm::LifecycleVmError),
    Ui(ui_vm::UiError),
    Frame(text_frame::FrameError),
}

#[derive(Debug, PartialEq, Eq)]
pub struct Preview {
    pub package: String,
    pub activity: String,
    pub text: String,
    pub svg: String,
    pub dex_ordinal: u32,
}

pub fn render_apk(apk: &[u8], budget_per_method: u64) -> Result<Preview, PreviewError> {
    let xml = apk::read_manifest(apk).map_err(PreviewError::Archive)?;
    let manifest = manifest::inspect_manifest(xml.as_ref()).map_err(PreviewError::Manifest)?;
    let activity = manifest.launcher.ok_or(PreviewError::NoLauncher)?;
    let class = format!("L{};", activity.replace('.', "/"));
    let unit = crate::classpath::find_unit(apk, &class).map_err(PreviewError::ClassPath)?;
    let dex = unit.bytes;
    let methods = dex::find_activity_lifecycle(dex.as_ref(), &class).map_err(PreviewError::Dex)?;
    let ui_refs = dex::find_preview_references(dex.as_ref(), &class).map_err(PreviewError::Dex)?;
    lifecycle_vm::run(
        lifecycle_vm::Phase::Constructor,
        methods.constructor.registers,
        methods.constructor.incoming,
        &methods.constructor.code,
        methods.super_ctor,
        budget_per_method,
    )
    .map_err(PreviewError::Constructor)?;
    let mut strings = ResourceStrings::new(apk);
    let text = ui_vm::run_preview(
        &methods.on_create,
        &ui_refs,
        methods.super_on_create,
        budget_per_method,
        &mut |id| strings.get(id),
    )
    .map_err(PreviewError::Ui)?;
    let svg =
        text_frame::render_text_frame(&manifest.package, &text).map_err(PreviewError::Frame)?;
    Ok(Preview {
        package: manifest.package,
        activity,
        text,
        svg,
        dex_ordinal: unit.ordinal,
    })
}

/// A lookup scans and validates the bounded AAPT2 table, so cap distinct
/// lookups per frame. Literal-only APKs never open resources.arsc.
const MAX_RESOURCE_IDS: usize = 4;
struct ResourceStrings<'a> {
    apk: &'a [u8],
    table: Option<&'a [u8]>,
    cache: Vec<(u32, String)>,
}

impl<'a> ResourceStrings<'a> {
    fn new(apk: &'a [u8]) -> Self {
        Self {
            apk,
            table: None,
            cache: Vec::new(),
        }
    }

    fn get(&mut self, id: u32) -> Result<String, ui_vm::ResourceTextError> {
        if let Some((_, value)) = self.cache.iter().find(|(key, _)| *key == id) {
            return Ok(value.clone());
        }
        if self.cache.len() >= MAX_RESOURCE_IDS {
            return Err(ui_vm::ResourceTextError::LookupLimit);
        }
        let table = match self.table {
            Some(table) => table,
            None => {
                let table =
                    apk::read_resource_table(self.apk).map_err(ui_vm::ResourceTextError::Table)?;
                self.table = Some(table);
                table
            }
        };
        let value =
            arsc_label::resolve_string(table, id).map_err(ui_vm::ResourceTextError::Resolve)?;
        self.cache.push((id, value.clone()));
        Ok(value)
    }
}
