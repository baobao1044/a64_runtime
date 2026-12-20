//! Bounded, package-local classpath over ordered APKs' canonical DEX members.
use crate::{apk, apk_inventory, dex};
use std::borrow::Cow;

const MAX_DEX_UNITS: usize = 16;
const MAX_TOTAL_DEX_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub struct DexUnit<'a> {
    /// One-based position in the whole set, not a DEX-local index.
    pub ordinal: u32,
    pub bytes: Cow<'a, [u8]>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ClassPathError {
    Inventory(apk_inventory::InventoryError),
    Archive(apk::ApkError),
    Dex { ordinal: u32, error: dex::DexError },
    MissingPrimaryOrGap,
    TooManyUnits,
    TooMuchDex,
    DuplicateClass,
    ClassNotFound,
}

/// Reusable package classpath. Stored members borrow the input archives;
/// deflated members are decompressed once and remain owned by this set.
#[derive(Debug, PartialEq, Eq)]
pub struct DexSet<'a> {
    units: Vec<DexUnit<'a>>,
}

impl<'a> DexSet<'a> {
    /// Load the consecutive root DEX members, independent of archive member order.
    /// This does not verify DEX contents; class resolution validates definition tables.
    pub fn load(apk: &'a [u8]) -> Result<Self, ClassPathError> {
        Self::load_archives(&[apk])
    }

    /// Load a classpath in caller-supplied archive order, then canonical DEX
    /// order within each archive. Each archive must start at classes.dex and
    /// have no ordinal gaps. Stored DEX remains borrowed from its own archive.
    /// The caller verifies that the archives belong together; this routine
    /// does not authenticate APKs or check package or signer consistency.
    pub fn load_archives(apks: &[&'a [u8]]) -> Result<Self, ClassPathError> {
        if apks.is_empty() {
            return Err(ClassPathError::MissingPrimaryOrGap);
        }
        if apks.len() > MAX_DEX_UNITS {
            return Err(ClassPathError::TooManyUnits);
        }
        let mut budget = LoadBudget::default();
        let mut units = Vec::new();
        for &apk in apks {
            visit_units(apk, &mut budget, |unit| {
                units.push(unit);
                Ok(())
            })?;
        }
        Ok(Self { units })
    }

    /// Find exactly one owner of `descriptor` based on its class definitions.
    /// A reference to the type in another DEX is not a definition.
    pub fn resolve(&self, descriptor: &str) -> Result<&DexUnit<'a>, ClassPathError> {
        let mut found = None;
        for unit in self.units() {
            if defines(unit, descriptor)? {
                remember_owner(&mut found, unit)?;
            }
        }
        found.ok_or(ClassPathError::ClassNotFound)
    }

    /// Return a member by its one-based classpath ordinal, not a DEX-local table ID.
    pub fn unit(&self, ordinal: u32) -> Option<&DexUnit<'a>> {
        let index = usize::try_from(ordinal.checked_sub(1)?).ok()?;
        self.units.get(index)
    }

    pub fn units(&self) -> &[DexUnit<'a>] {
        &self.units
    }
}

/// Resolve a single class without retaining every DEX's decompressed contents.
pub fn find_unit<'a>(apk: &'a [u8], descriptor: &str) -> Result<DexUnit<'a>, ClassPathError> {
    let mut found = None;
    visit_units(apk, &mut LoadBudget::default(), |unit| {
        if defines(&unit, descriptor)? {
            remember_owner(&mut found, unit)?;
        }
        Ok(())
    })?;
    found.ok_or(ClassPathError::ClassNotFound)
}

fn defines(unit: &DexUnit<'_>, descriptor: &str) -> Result<bool, ClassPathError> {
    dex::defines_class(&unit.bytes, descriptor).map_err(|error| ClassPathError::Dex {
        ordinal: unit.ordinal,
        error,
    })
}

fn remember_owner<T>(found: &mut Option<T>, unit: T) -> Result<(), ClassPathError> {
    if found.is_some() {
        return Err(ClassPathError::DuplicateClass);
    }
    *found = Some(unit);
    Ok(())
}

#[derive(Default)]
struct LoadBudget {
    units: usize,
    bytes: usize,
}

impl LoadBudget {
    fn add_bytes(&mut self, size: usize) -> Result<(), ClassPathError> {
        self.bytes = self
            .bytes
            .checked_add(size)
            .filter(|&n| n <= MAX_TOTAL_DEX_BYTES)
            .ok_or(ClassPathError::TooMuchDex)?;
        Ok(())
    }
}

fn visit_units<'a>(
    apk: &'a [u8],
    budget: &mut LoadBudget,
    mut visit: impl FnMut(DexUnit<'a>) -> Result<(), ClassPathError>,
) -> Result<(), ClassPathError> {
    let inventory = apk_inventory::inspect_inventory(apk).map_err(ClassPathError::Inventory)?;
    if inventory.dex_names.is_empty() {
        return Err(ClassPathError::MissingPrimaryOrGap);
    }
    if inventory.dex_names.len() > MAX_DEX_UNITS - budget.units {
        return Err(ClassPathError::TooManyUnits);
    }
    for (i, declared) in inventory.dex_names.iter().enumerate() {
        let local_ordinal = (i + 1) as u32;
        let canonical = if local_ordinal == 1 {
            String::from("classes.dex")
        } else {
            format!("classes{local_ordinal}.dex")
        };
        if declared != &canonical {
            return Err(ClassPathError::MissingPrimaryOrGap);
        }
        let bytes = apk::read_dex_member(apk, local_ordinal).map_err(ClassPathError::Archive)?;
        budget.add_bytes(bytes.len())?;
        budget.units += 1;
        let ordinal = budget.units as u32;
        visit(DexUnit { ordinal, bytes })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const APK: &[u8] = include_bytes!("../fixtures/multidex/multidex-textview.apk");
    const DUPLICATE: &[u8] = include_bytes!("../fixtures/multidex/duplicate-class.apk");
    const COMPRESSED: &[u8] = include_bytes!("../fixtures/compressed/textview-deflate.apk");
    const PRIMARY: &str = "Lcom/example/smoke/Smoke;";
    const STANDARD_APK: &[u8] = include_bytes!("../fixtures/standard/standard-smoke.apk");
    const STANDARD: &str = "Lcom/example/standard/Smoke;";
    const LAUNCHER: &str = "Lcom/example/textview/MainActivity;";

    #[test]
    fn caches_units_and_resolves_by_definition() {
        let set = DexSet::load(APK).unwrap();
        assert_eq!(set.units().len(), 2);
        for (class, ordinal) in [(PRIMARY, 1), (LAUNCHER, 2)] {
            let resolved = set.resolve(class).unwrap();
            assert_eq!(resolved.ordinal, ordinal);
            assert!(std::ptr::eq(resolved, set.unit(ordinal).unwrap()));
            assert_eq!(resolved, &find_unit(APK, class).unwrap());
        }
        assert!(set.unit(0).is_none());
        assert!(set.unit(3).is_none());
        assert!(set.unit(u32::MAX).is_none());
        assert_eq!(
            set.resolve("Lcom/example/not/Present;"),
            Err(ClassPathError::ClassNotFound),
        );
    }

    #[test]
    fn multiple_archives_keep_global_ordinals_and_their_own_root_dex() {
        let set = DexSet::load_archives(&[STANDARD_APK, APK]).unwrap();
        assert_eq!(set.units().len(), 3);
        for (class, global, archive, local) in [
            (STANDARD, 1, STANDARD_APK, 1),
            (PRIMARY, 2, APK, 1),
            (LAUNCHER, 3, APK, 2),
        ] {
            let resolved = set.resolve(class).unwrap();
            assert_eq!(resolved.ordinal, global);
            assert!(std::ptr::eq(resolved, set.unit(global).unwrap()));
            assert_eq!(
                resolved.bytes,
                apk::read_dex_member(archive, local).unwrap()
            );
        }
        let swapped = DexSet::load_archives(&[APK, STANDARD_APK]).unwrap();
        assert_eq!(swapped.resolve(STANDARD).unwrap().ordinal, 3);
        assert_eq!(
            DexSet::load_archives(&[APK]),
            DexSet::load(APK),
            "single-archive public behavior remains unchanged"
        );
    }

    #[test]
    fn multiple_archives_reject_duplicate_definitions_on_resolution() {
        let set = DexSet::load_archives(&[APK, COMPRESSED]).unwrap();
        assert_eq!(set.resolve(LAUNCHER), Err(ClassPathError::DuplicateClass));
        assert_eq!(set.resolve(PRIMARY).unwrap().ordinal, 1);
        assert!(matches!(set.unit(3).unwrap().bytes, Cow::Owned(_)));
    }

    #[test]
    fn caps_apply_to_the_combined_classpath() {
        assert_eq!(
            DexSet::load_archives(&[]),
            Err(ClassPathError::MissingPrimaryOrGap)
        );
        let full = [APK; MAX_DEX_UNITS / 2];
        assert_eq!(
            DexSet::load_archives(&full).unwrap().units().len(),
            MAX_DEX_UNITS
        );
        let mut too_many = full.to_vec();
        too_many.push(STANDARD_APK);
        assert_eq!(
            DexSet::load_archives(&too_many),
            Err(ClassPathError::TooManyUnits)
        );
        assert_eq!(
            DexSet::load_archives(&[STANDARD_APK; MAX_DEX_UNITS + 1]),
            Err(ClassPathError::TooManyUnits)
        );

        let mut budget = LoadBudget::default();
        budget.add_bytes(MAX_TOTAL_DEX_BYTES / 2).unwrap();
        budget.add_bytes(MAX_TOTAL_DEX_BYTES / 2).unwrap();
        assert_eq!(budget.add_bytes(1), Err(ClassPathError::TooMuchDex));
        assert_eq!(
            budget.add_bytes(usize::MAX),
            Err(ClassPathError::TooMuchDex)
        );
        assert_eq!(budget.bytes, MAX_TOTAL_DEX_BYTES);
    }

    #[test]
    fn retains_one_inflated_copy_and_returns_borrows() {
        let set = DexSet::load(COMPRESSED).unwrap();
        let unit = set.resolve(LAUNCHER).unwrap();
        assert!(matches!(unit.bytes, Cow::Owned(_)));
        assert!(std::ptr::eq(unit, set.resolve(LAUNCHER).unwrap()));
    }

    #[test]
    fn refuses_duplicate_class_owners() {
        let set = DexSet::load(DUPLICATE).unwrap();
        assert_eq!(set.resolve(LAUNCHER), Err(ClassPathError::DuplicateClass));
        assert_eq!(
            find_unit(DUPLICATE, LAUNCHER),
            Err(ClassPathError::DuplicateClass)
        );
    }

    #[test]
    fn refuses_gap_in_root_dex_ordinals() {
        let mut apk = APK.to_vec();
        let name = b"classes2.dex";
        let offsets: Vec<_> = APK
            .windows(name.len())
            .enumerate()
            .filter_map(|(offset, bytes)| (bytes == name).then_some(offset))
            .collect();
        assert_eq!(offsets.len(), 2);
        for offset in offsets {
            apk[offset..offset + name.len()].copy_from_slice(b"classes3.dex");
        }
        assert_eq!(DexSet::load(&apk), Err(ClassPathError::MissingPrimaryOrGap));
        assert_eq!(
            DexSet::load_archives(&[STANDARD_APK, &apk]),
            Err(ClassPathError::MissingPrimaryOrGap)
        );
        assert_eq!(
            find_unit(&apk, PRIMARY),
            Err(ClassPathError::MissingPrimaryOrGap)
        );
    }
}
