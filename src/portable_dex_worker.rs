//! The portable VM is not fixture-specific; this CLI wrapper is intentionally
//! limited to exact project-owned signed packages until other inputs are authorized.
use crate::{
    apk, apk_v2_digest,
    classpath::DexSet,
    manifest,
    portable_dex_vm::{DispatchKind, MethodName, PortableError, PortableNestedInputSession, PortableProgram, PortableRun},
    verified_splits,
};

const ALPHA: &[u8] = include_bytes!("../fixtures/portable_dex/portable-alpha-v2.apk");
const BETA: &[u8] = include_bytes!("../fixtures/portable_dex/portable-beta-v2.apk");
const FIELD_ALPHA: &[u8] =
    include_bytes!("../fixtures/portable_fields/portable-fields-alpha-v2.apk");
const FIELD_ACTIVITY: &[u8] =
    include_bytes!("../fixtures/portable_fields/portable-fields-activity-v2.apk");

const DEX_PRIMARY: &[u8] =
    include_bytes!("../fixtures/portable_multidex/portable-multidex-primary-v2.apk");
const DEX_SECONDARY: &[u8] =
    include_bytes!("../fixtures/portable_multidex/portable-multidex-secondary-v2.apk");
const DEX_DUPLICATE: &[u8] =
    include_bytes!("../fixtures/portable_multidex/portable-multidex-duplicate-v2.apk");

#[derive(Clone, Copy)]
pub enum Task {
    Run,
    UnsupportedControl,
    Fields,
}

pub fn run_owned(archive: &[u8], task: Task, input: i32, fuel: u64) -> Result<PortableRun, String> {
    verified_splits::inspect_verified_set(&[archive])
        .map_err(|e| format!("signature verification: {e:?}"))?;
    let (class, method) = match (archive, task) {
        (bytes, Task::Run) if bytes == ALPHA => ("Lcom/example/portablealpha/Entry;", "run"),
        (bytes, Task::Run) if bytes == BETA => ("Lcom/example/portablebeta/Launch;", "evaluate"),
        (bytes, Task::Fields) if bytes == FIELD_ALPHA => ("Lcom/example/fieldalpha/Entry;", "run"),
        (bytes, Task::UnsupportedControl) if bytes == ALPHA => {
            ("Lcom/example/portablealpha/Entry;", "unsupported")
        }
        _ => {
            return Err(
                "portable runtime CLI only accepts the unchanged owned APK for the selected test"
                    .into(),
            );
        }
    };
    load_program(archive)?
        .run(class, method, input, fuel)
        .map_err(|e| format!("portable runtime: {e:?}"))
}

fn load_program(archive: &[u8]) -> Result<PortableProgram, String> {
    let set = DexSet::load(archive).map_err(|e| format!("portable class path: {e:?}"))?;
    let [unit] = set.units() else {
        return Err("portable runtime does not support multiple DEX units yet".into());
    };
    PortableProgram::from_dex(&unit.bytes).map_err(|e| format!("portable runtime: {e:?}"))
}

/// The caller must already authorize the exact ordinary package. This verifies
/// the specified byte pin and APK signature integrity, not publisher trust or
/// an Android install. It derives the only launcher from the actual manifest;
/// the test-only report()I method observes that same Activity's guest state.
pub fn run_manifest_lifecycle(
    archive: &[u8],
    expected_sha256: &[u8; 32],
    fuel: u64,
) -> Result<PortableRun, String> {
    verified_splits::inspect_verified_set(&[archive])
        .map_err(|e| format!("signature verification: {e:?}"))?;
    let hash =
        apk_v2_digest::sha256(archive).map_err(|e| format!("owned lifecycle byte pin: {e:?}"))?;
    if &hash != expected_sha256 {
        return Err("lifecycle package does not match the authorized byte pin".into());
    }
    let xml = apk::read_manifest(archive).map_err(|e| format!("lifecycle manifest: {e:?}"))?;
    let declared =
        manifest::inspect_manifest(&xml).map_err(|e| format!("lifecycle manifest: {e:?}"))?;
    let launcher = declared
        .launcher
        .ok_or("no supported launcher Activity in the authenticated manifest")?;
    let class = format!("L{};", launcher.replace('.', "/"));
    load_program(archive)?
        .run_activity(&class, "report", fuel)
        .map_err(|e| format!("portable lifecycle: {e:?}"))
}

pub fn run_owned_lifecycle(archive: &[u8], fuel: u64) -> Result<PortableRun, String> {
    let expected = apk_v2_digest::sha256(FIELD_ACTIVITY)
        .map_err(|e| format!("built-in lifecycle byte pin: {e:?}"))?;
    run_manifest_lifecycle(archive, &expected, fuel)
}

/// Verified portable Activity and its completed host preview. steps only
/// counts real guest DEX instructions through construction and onCreate.
#[derive(Debug, PartialEq, Eq)]
pub struct PortableTextFrame {
    pub launcher_unit: u32,
    pub dex_units: usize,
    pub steps: u64,
    pub svg: String,
}

/// The caller supplies an already authorized exact owned APK pin; this is
/// not trust-on-first-use, app installation, or publisher certification.
/// Verify the signature and derive the single launcher from its binary
/// manifest. Only after the guest has attached a TextView and returned from
/// onCreate does this produce a bounded host SVG. The manifest label is
/// deliberately not an input to drawing. No files or network side effects.
pub fn render_manifest_text(
    archive: &[u8],
    expected_sha256: &[u8; 32],
    fuel: u64,
) -> Result<PortableTextFrame, String> {
    let prepared = prepare_verified_activity(archive, expected_sha256)?;
    let run = prepared
        .program
        .run_text_activity(&prepared.class, prepared.resources, fuel)
        .map_err(|e| format!("portable text execution: {e:?}"))?;
    let svg = crate::text_frame::render_text_frame("Portable Activity", &run.text)
        .map_err(|e| format!("portable text frame: {e}"))?;
    Ok(PortableTextFrame {
        launcher_unit: prepared.launcher_unit,
        dex_units: prepared.dex_units,
        steps: run.steps,
        svg,
    })
}

/// Opt-in, in-memory-only host component for the same exact owned APK.
/// The existing signature, byte pin, manifest and linked launcher checks
/// remain in force. Callers cannot supply a separate guest program or table.
pub struct VerifiedNestedActivity<'archive> {
    archive: &'archive [u8],
    prepared: VerifiedActivity<'archive>,
}

impl<'archive> VerifiedNestedActivity<'archive> {
    pub fn prepare(owned_apk: &'archive [u8], expected_sha256: &[u8; 32]) -> Result<Self, String> {
        let prepared = prepare_verified_activity(owned_apk, expected_sha256)?;
        Ok(Self { archive: owned_apk, prepared })
    }

    /// Start an independent nested scene without activating a wire protocol.
    pub fn start(&self, boot_fuel: u64) -> Result<PortableNestedInputSession<'_>, PortableError> {
        self.prepared.program.start_verified_nested_input(
            &self.prepared.class, self.prepared.resources, boot_fuel, self.archive,
        )
    }
}

/// Candidate direct Activity descriptors from the already verified and byte-pinned
/// manifest. The VM still checks the linked class and Activity ancestry.
pub(crate) struct VerifiedActivityDestinations {
    descriptors: Vec<String>,
}

impl VerifiedActivityDestinations {
    pub(crate) fn permits(&self, descriptor: &str) -> bool {
        self.descriptors.iter().any(|candidate| candidate == descriptor)
    }

    #[cfg(test)]
    pub(crate) fn for_test(descriptors: &[&str]) -> Self {
        Self {
            descriptors: descriptors.iter().map(|descriptor| (*descriptor).to_owned()).collect(),
        }
    }
}

pub(crate) struct VerifiedActivity<'a> {
    pub class: String,
    pub launcher_unit: u32,
    pub dex_units: usize,
    pub program: PortableProgram,
    pub resources: Option<&'a [u8]>,
    pub(crate) destinations: VerifiedActivityDestinations,
}

/// Shared signed manifest/canonical DEX/table preparation for snapshot and
/// input workflows. No caller-selected class, app label or guest code here.
pub(crate) fn prepare_verified_activity<'a>(
    archive: &'a [u8],
    expected_sha256: &[u8; 32],
) -> Result<VerifiedActivity<'a>, String> {
    verified_splits::inspect_verified_set(&[archive])
        .map_err(|e| format!("signature verification: {e:?}"))?;
    let actual =
        apk_v2_digest::sha256(archive).map_err(|e| format!("portable text byte pin: {e:?}"))?;
    if &actual != expected_sha256 {
        return Err("portable text package does not match the authorized byte pin".into());
    }
    let xml = apk::read_manifest(archive).map_err(|e| format!("portable text manifest: {e:?}"))?;
    let declared =
        manifest::inspect_manifest(&xml).map_err(|e| format!("portable text manifest: {e:?}"))?;
    let launcher = declared
        .launcher
        .ok_or("no supported launcher Activity in the authenticated manifest")?;
    let class = format!("L{};", launcher.replace('.', "/"));
    let set = DexSet::load(archive).map_err(|e| format!("portable text class path: {e:?}"))?;
    let members: Vec<_> = set.units().iter().map(|unit| unit.bytes.as_ref()).collect();
    let program = PortableProgram::from_dex_units(&members)
        .map_err(|e| format!("portable text link: {e:?}"))?;
    let launcher_unit = program
        .class_unit(&class)
        .ok_or("manifest launcher has no unique owned DEX definition")?;
    let resources = apk::read_optional_resource_table(archive)
        .map_err(|e| format!("portable text resources: {e:?}"))?;
    // Extra destination metadata is fail-closed without changing legacy boot.
    let destinations = VerifiedActivityDestinations {
        descriptors: manifest::direct_activity_destinations(&xml).unwrap_or_default(),
    };
    Ok(VerifiedActivity {
        class,
        launcher_unit,
        dex_units: members.len(),
        program,
        resources,
        destinations,
    })
}

pub struct PortableMultiRun {
    pub launcher: String,
    pub launcher_unit: u32,
    pub dex_units: usize,
    pub origins: std::collections::BTreeMap<String, u32>,
    pub run: PortableRun,
}

/// Release test wrapper: accept only the unchanged owned signed cohort. The
/// duplicate is deliberately validly signed so it reaches the actual linker.
pub fn run_owned_multidex_lifecycle(archive: &[u8], fuel: u64) -> Result<PortableMultiRun, String> {
    verified_splits::inspect_verified_set(&[archive])
        .map_err(|e| format!("signature verification: {e:?}"))?;
    if ![DEX_PRIMARY, DEX_SECONDARY, DEX_DUPLICATE].contains(&archive) {
        return Err("multi-DEX lifecycle only accepts exact signed owned fixtures".into());
    }
    let bin = apk::read_manifest(archive).map_err(|e| format!("multi-DEX manifest: {e:?}"))?;
    let manifest =
        manifest::inspect_manifest(&bin).map_err(|e| format!("multi-DEX manifest: {e:?}"))?;
    let launcher = manifest
        .launcher
        .ok_or("no supported launcher Activity in the authenticated manifest")?;
    let class = format!("L{};", launcher.replace('.', "/"));
    let set = DexSet::load(archive).map_err(|e| format!("multi-DEX class path: {e:?}"))?;
    if set.units().len() != 2 {
        return Err("expected two canonical DEX units for this owned proof".into());
    }
    let bytes: Vec<_> = set.units().iter().map(|unit| unit.bytes.as_ref()).collect();
    let program = PortableProgram::from_dex_units(&bytes)
        .map_err(|e| format!("portable multi-DEX link: {e:?}"))?;
    let launcher_unit = program
        .class_unit(&class)
        .ok_or("manifest launcher has no unique owned DEX definition")?;
    let run = program
        .run_activity(&class, "report", fuel)
        .map_err(|e| format!("portable multi-DEX lifecycle: {e:?}"))?;
    let mut origins = std::collections::BTreeMap::from([(class.clone(), launcher_unit)]);
    for tr in &run.trace {
        for name in [
            Some(tr.caller.class.as_str()),
            Some(tr.declared.class.as_str()),
            Some(tr.selected.class.as_str()),
            tr.receiver.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            if let Some(unit) = program.class_unit(name) {
                origins.entry(name.to_owned()).or_insert(unit);
            }
        }
    }
    Ok(PortableMultiRun {
        launcher: class,
        launcher_unit,
        dex_units: set.units().len(),
        origins,
        run,
    })
}

pub fn evidence_multidex(result: &PortableMultiRun) -> String {
    use std::fmt::Write;
    let mut out = format!(
        "launcher={} unit={} dex_units={}\n",
        result.launcher, result.launcher_unit, result.dex_units
    );
    for (class, unit) in &result.origins {
        writeln!(&mut out, "dex-def class={class} unit={unit}")
            .expect("writing to String cannot fail");
    }
    out.push_str(&evidence(&result.run));
    out
}

fn tag(name: &MethodName) -> String {
    format!(
        "{}::{}/{}->{}",
        name.class,
        name.method,
        name.params,
        if name.returns_int { "int" } else { "void" }
    )
}

/// A response exists only after the VM returns a complete validated integer.
pub fn evidence(run: &PortableRun) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for tr in &run.trace {
        let kind = match tr.kind {
            DispatchKind::Constructor => "constructor",
            DispatchKind::Virtual => "virtual",
            DispatchKind::Static => "static",
            DispatchKind::PrivateDirect => "private-direct",
        };
        writeln!(
            &mut out,
            "dispatch kind={kind} caller={} pc={} declared={} selected={} receiver={}",
            tag(&tr.caller),
            tr.pc,
            tag(&tr.declared),
            tag(&tr.selected),
            tr.receiver.as_deref().unwrap_or("-")
        )
        .expect("writing to String cannot fail");
    }
    writeln!(&mut out, "value={} steps={}", run.value, run.steps)
        .expect("writing to String cannot fail");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg_attr(not(windows), ignore = "signed owned APK admission requires Windows CNG")]
    fn same_signed_manifest_launch_runs_when_owned_dex_units_swap() {
        let a = run_owned_multidex_lifecycle(DEX_PRIMARY, 1024).unwrap();
        let b = run_owned_multidex_lifecycle(DEX_SECONDARY, 1024).unwrap();
        assert_eq!(a.run.value, 59);
        assert_eq!(a.run, b.run);
        assert_eq!((a.launcher_unit, b.launcher_unit), (1, 2));
        assert_eq!((a.dex_units, b.dex_units), (2, 2));
        assert_eq!(
            a.origins.get("Lcom/example/fieldmultidex/CounterBook;"),
            Some(&2)
        );
        assert_eq!(
            b.origins.get("Lcom/example/fieldmultidex/CounterBook;"),
            Some(&1)
        );
        let trace = evidence_multidex(&a);
        assert!(
            trace.contains("Branch;::score")
                && trace.contains("TripleBranch;::score")
                && trace.contains("RoutingMath;::adjust"),
            "{trace}"
        );
        let failure = run_owned_multidex_lifecycle(DEX_PRIMARY, a.run.steps - 1)
            .err()
            .unwrap();
        assert!(failure.contains("Fuel"), "{failure}");
    }

    #[test]
    #[cfg_attr(not(windows), ignore = "signed owned APK admission requires Windows CNG")]
    fn multidef_and_integrity_errors_do_not_produce_a_lifecycle_result() {
        let bad = run_owned_multidex_lifecycle(DEX_DUPLICATE, 1024)
            .err()
            .unwrap();
        assert!(
            bad.to_lowercase().contains("duplicate") && bad.contains("link"),
            "{bad}"
        );
        let unsigned =
            include_bytes!("../fixtures/portable_multidex/portable-multidex-primary.apk");
        let mut tampered = DEX_SECONDARY.to_vec();
        let d = tampered
            .windows(8)
            .position(|v| v == b"dex\n035\0")
            .unwrap();
        tampered[d + 24] ^= 1;
        for archive in [unsigned.as_slice(), &tampered] {
            let err = run_owned_multidex_lifecycle(archive, 1024).err().unwrap();
            assert!(err.contains("signature verification"), "{err}");
        }
    }

    #[test]
    #[cfg_attr(not(windows), ignore = "signed owned APK admission requires Windows CNG")]
    fn typed_fields_keep_inherited_slots_and_two_live_objects_separate() {
        for n in [-5i32, 0, 7, i32::MAX, i32::MIN] {
            let result = run_owned(FIELD_ALPHA, Task::Fields, n, 1024).unwrap();
            assert_eq!(result.value, n.wrapping_mul(25).wrapping_add(6));
        }
    }

    #[test]
    #[cfg_attr(not(windows), ignore = "built-in owned fixture byte pin requires Windows CNG")]
    fn real_signed_manifest_launcher_runs_and_report_reads_same_owned_receiver() {
        let result = run_owned_lifecycle(FIELD_ACTIVITY, 1024).unwrap();
        assert_eq!(result.value, 21);
        let report = evidence(&result);
        assert!(
            report.contains("Lcom/example/fieldlifecycle/LedgerScreen;"),
            "{report}"
        );
        let fail = run_owned_lifecycle(FIELD_ACTIVITY, 1).unwrap_err();
        assert!(fail.contains("Fuel"), "{fail}");
    }

    #[test]
    #[cfg_attr(not(windows), ignore = "built-in owned fixture byte pin requires Windows CNG")]
    fn lifecycle_launcher_is_validated_after_signature_and_caller_pin() {
        let unsigned = include_bytes!("../fixtures/portable_fields/portable-fields-activity.apk");
        let err = run_owned_lifecycle(unsigned, 1024).unwrap_err();
        assert!(err.contains("signature verification"), "{err}");
        let err = run_owned_lifecycle(ALPHA, 1024).unwrap_err();
        assert!(err.contains("authorized byte pin"), "{err}");
        let own = apk_v2_digest::sha256(ALPHA).unwrap();
        let err = run_manifest_lifecycle(ALPHA, &own, 1024).unwrap_err();
        assert!(err.contains("no supported launcher Activity"), "{err}");
    }

    #[test]
    #[cfg_attr(not(windows), ignore = "signed owned APK admission requires Windows CNG")]
    fn independent_owned_packages_show_virtual_override_inheritance_and_integer_flow() {
        for (apk, x, want, declared, actual, receiver) in [
            (
                ALPHA,
                -5,
                -15,
                "/Transform;::apply",
                "/Times;::apply",
                "/Times;",
            ),
            (
                ALPHA,
                5,
                12,
                "/Transform;::apply",
                "/Plus;::apply",
                "/Plus;",
            ),
            (BETA, 0, 11, "/Root;::score", "/Middle;::score", "/Tip;"),
            (BETA, 5, 21, "/Root;::score", "/Middle;::score", "/Tip;"),
        ] {
            let r = run_owned(apk, Task::Run, x, 1024).unwrap();
            assert_eq!(r.value, want);
            let row = evidence(&r)
                .lines()
                .find(|s| s.starts_with("dispatch kind=virtual"))
                .unwrap()
                .to_owned();
            assert!(
                row.contains(declared) && row.contains(actual) && row.ends_with(receiver),
                "{row}"
            );
        }
    }

    #[test]
    #[cfg_attr(not(windows), ignore = "signed owned APK admission requires Windows CNG")]
    fn unsupported_external_call_and_low_fuel_do_not_complete() {
        let bad = run_owned(ALPHA, Task::UnsupportedControl, -35, 1024).unwrap_err();
        assert!(
            bad.contains("Unsupported") && bad.contains("java/lang/Math"),
            "{bad}"
        );
        for apk in [ALPHA, BETA] {
            let low = run_owned(apk, Task::Run, 5, 1).unwrap_err();
            assert!(low.contains("Fuel"), "{low}");
        }
    }
    #[test]
    fn integrity_and_pinning_precede_even_the_portable_runtime() {
        let unsigned = include_bytes!("../fixtures/portable_dex/portable-alpha.apk");
        let unrelated = include_bytes!("../fixtures/binder_ui/binder-ui-v2.apk");
        let mut changed = ALPHA.to_vec();
        let dx = changed.windows(8).position(|w| w == b"dex\n035\0").unwrap();
        changed[dx + 24] ^= 1;
        for input in [unsigned.as_slice(), unrelated.as_slice(), &changed] {
            let err = run_owned(input, Task::Run, 1, 1024).unwrap_err();
            assert!(
                err.contains("signature verification") || err.contains("only accepts"),
                "{err}"
            );
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn owned_signed_dex_launch_fails_closed_without_cng() {
        let worker = run_owned(ALPHA, Task::Run, 5, 1024).unwrap_err();
        assert!(
            worker.starts_with("signature verification:") && worker.contains("UnsupportedPlatform"),
            "{worker}"
        );
        let built_in = run_owned_lifecycle(FIELD_ACTIVITY, 1024).unwrap_err();
        assert_eq!(built_in, "built-in lifecycle byte pin: UnsupportedHost");
    }
}
