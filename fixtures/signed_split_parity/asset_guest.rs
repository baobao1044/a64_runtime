// Test-only composition of two established paths. Neither gets new APIs.
use a64_runtime::{
    elf_dynlink::link_dsos,
    guest_cpu::{CpuState, Reg, Reg31Role, Width},
    guest_dbt::DbtEngine,
    guest_mem::Perms,
    signed_assets::read_signed_asset,
};
use std::{collections::BTreeMap, fs, path::PathBuf};

const MEM: u64 = 0x5000_0000;
const BASE_OFFSET: usize = 16;
const FEATURE_OFFSET: usize = 128;
const END_PC: u64 = 0x5100_0000;
const EXPECTED_BASE: &[u8] = b"Hello from verified base";
const EXPECTED_FEATURE: [&[u8]; 2] = [
    b"Hello from verified split A",
    b"Hello from verified split B",
];
const EXPECTED_TOTALS: [u64; 2] = [(2289 << 32) | 2531, (2289 << 32) | 2532];

fn main() {
    assert!(cfg!(all(windows, target_arch = "x86_64")), "CNG/Win64 witness only");
    let mut args = std::env::args_os().skip(1);
    let directory = PathBuf::from(args.next().expect("fixed owned signed input directory"));
    let elf = fs::read(args.next().expect("compiled owned AArch64 ELF")).unwrap();
    assert!(args.next().is_none());
    let base = fs::read(directory.join("base.apk")).unwrap();
    let feature = [
        fs::read(directory.join("feature-A.apk")).unwrap(),
        fs::read(directory.join("feature-B.apk")).unwrap(),
    ];
    let mut linked = link_dsos(&[("libasset_observer.so", &elf)], &BTreeMap::new()).unwrap();
    let entry = linked.lookup_symbol("asset_byte_totals").unwrap();
    let mut dbt = DbtEngine::new();
    linked.memory.map(MEM, 4096, Perms::READ_WRITE, &[]).unwrap();
    let mut retired = 0;
    let mut native = 0;
    let mut fallback = 0;

    // One retained code cache and data page, opposite argument orders and
    // both alternatives; a second OS process runs this entire schedule again.
    for (index, (selected, reverse)) in
        [(0, false), (1, true), (0, true), (1, false), (0, false)].into_iter().enumerate()
    {
        let split = feature[selected].as_slice();
        let parts = if reverse { [split, base.as_slice()] } else { [base.as_slice(), split] };
        let base_asset = read_signed_asset(&parts, "base.txt").unwrap();
        let split_asset = read_signed_asset(&parts, "hello.txt").unwrap();
        assert_eq!(base_asset.package, "com.example.assetsplit");
        assert_eq!(split_asset.package, base_asset.package);
        assert_eq!(base_asset.owner_index, usize::from(reverse));
        assert_eq!(split_asset.owner_index, usize::from(!reverse));
        assert_eq!(base_asset.bytes.as_ref(), EXPECTED_BASE);
        assert_eq!(split_asset.bytes.as_ref(), EXPECTED_FEATURE[selected]);

        // Only the actual returned buffers reach the guest, not the oracle
        // strings. Fill other bytes with poison so accidental over-read would
        // change the independently expected arithmetic result.
        let mut page = [0xcdu8; 4096];
        page[BASE_OFFSET..BASE_OFFSET + base_asset.bytes.len()].copy_from_slice(&base_asset.bytes);
        page[FEATURE_OFFSET..FEATURE_OFFSET + split_asset.bytes.len()].copy_from_slice(&split_asset.bytes);
        linked.memory.write(MEM, &page).unwrap();

        let mut cpu = CpuState::default();
        cpu.set_pc(entry).unwrap();
        for (reg, value) in [
            (0, MEM + BASE_OFFSET as u64), (1, base_asset.bytes.len() as u64),
            (2, MEM + FEATURE_OFFSET as u64), (3, split_asset.bytes.len() as u64),
            (30, END_PC),
        ] {
            cpu.write(Reg::new(reg, Reg31Role::Zero).unwrap(), Width::X64, value);
        }
        cpu.write(Reg::new(31, Reg31Role::StackPointer).unwrap(), Width::X64, MEM + 4096);
        let result = dbt.run(&mut cpu, &mut linked.memory, END_PC, 1500).unwrap();
        assert_eq!(result.x0, EXPECTED_TOTALS[selected]);
        assert_eq!(cpu.pc(), END_PC);
        assert!(result.instructions > 50 && result.native_entries > 0);
        assert!(result.interpreter_steps < result.instructions);
        let mut observed = [0u8; 4096];
        linked.memory.read(MEM, &mut observed).unwrap();
        assert_eq!(observed, page);
        retired += result.instructions;
        native += result.native_entries;
        fallback += result.interpreter_steps;
        println!(
            concat!("SPLIT_GUEST_ROW {{\"index\":{},\"variant\":\"{}\",\"split_first\":{},",
                    "\"base_bytes\":{},\"feature_bytes\":{},\"base_total\":{},\"feature_total\":{},",
                    "\"retired\":{},\"native_entries\":{},\"interpreter_steps\":{}}}"),
            index, ["A", "B"][selected], reverse, base_asset.bytes.len(), split_asset.bytes.len(),
            result.x0 >> 32, result.x0 as u32, result.instructions, result.native_entries,
            result.interpreter_steps
        );
    }
    println!("SPLIT_GUEST_TOTAL {{\"retired\":{retired},\"native_entries\":{native},\"interpreter_steps\":{fallback}}}");
}
