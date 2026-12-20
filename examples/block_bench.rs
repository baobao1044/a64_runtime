//! Small reproducible microbenchmark, not a measure of Android/FPS.
use a64_runtime::guest_cache::BlockCache;
use a64_runtime::guest_cpu::{CpuState, Reg, Reg31Role, Width};
use a64_runtime::guest_decode::decode;
use a64_runtime::guest_machine;
use a64_runtime::guest_mem::{GuestMemory, Perms};
use std::hint::black_box;
use std::time::{Duration, Instant};

const N: usize = 64;
const ITER: usize = 500;
const REPEATS: usize = 7;
const BASE: u64 = 0x10000;
const SENTINEL: u64 = 0x30000;

fn sample(mut f: impl FnMut(u64) -> u64) -> Duration {
    let start = Instant::now();
    let mut sum = 0u64;
    for i in 0..ITER {
        sum = sum.wrapping_add(f(black_box(i as u64)));
    }
    black_box(sum);
    start.elapsed()
}

fn median(values: &mut [Duration]) -> Duration {
    values.sort_unstable();
    values[values.len() / 2]
}

fn main() -> Result<(), String> {
    if !cfg!(all(target_os = "windows", target_arch = "x86_64")) {
        return Err("benchmark compares Win64 native paths only".into());
    }
    let words = [0x91000400u32; N]; // ADD X0,X0,#1
    let bytes: Vec<_> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let ops: Vec<_> = words
        .iter()
        .map(|w| decode(*w).expect("fixture words"))
        .collect();
    let x0 = Reg::new(0, Reg31Role::Zero).unwrap();
    let init = |x| {
        let mut cpu = CpuState::default();
        cpu.set_pc(BASE).unwrap();
        cpu.write(x0, Width::X64, x);
        cpu
    };
    let mut mem = GuestMemory::new();
    mem.map(BASE, bytes.len(), Perms::READ_EXECUTE, &bytes)
        .map_err(|e| format!("{e:?}"))?;
    let mut cache = BlockCache::new(16);
    let mut warm = init(0);
    cache
        .run(&ops, &mut warm, N as u64)
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(warm.read(x0, Width::X64), N as u64);
    let mut timings: [Vec<_>; 3] = [Vec::new(), Vec::new(), Vec::new()];
    for round in 0..REPEATS {
        for offset in 0..3 {
            let mode = (round + offset) % 3;
            timings[mode].push(sample(|input| {
                let mut cpu = init(input);
                match mode {
                    0 => {
                        for _ in 0..N {
                            black_box(guest_machine::step(&mut cpu, &mut mem, SENTINEL).unwrap());
                        }
                    }
                    1 => {
                        black_box(a64_runtime::guest_block::run(&ops, &mut cpu, N as u64).unwrap());
                    }
                    _ => {
                        black_box(cache.run(&ops, &mut cpu, N as u64).unwrap());
                    }
                }
                assert_eq!(cpu.pc(), BASE + 4 * N as u64);
                let result = cpu.read(x0, Width::X64);
                assert_eq!(result, input + N as u64);
                result
            }));
        }
    }
    for (tag, results) in ["interpreter", "compile_per_call", "warm_cache"]
        .into_iter()
        .zip(&mut timings)
    {
        println!(
            "{tag}: {:.1} ns per {N}-instruction call (median over {REPEATS}×{ITER})",
            median(results).as_secs_f64() * 1e9 / ITER as f64
        );
    }
    let s = cache.stats();
    println!(
        "cache hits={}, misses={}, evictions={}",
        s.hits, s.misses, s.evictions
    );
    assert_eq!(s.hits as usize, REPEATS * ITER);
    assert_eq!(s.misses, 1);

    // Multi-block cache scaling (512 distinct blocks in extended O(1) cache).
    const DISTINCT: usize = 512;
    let distinct_blocks: Vec<Vec<_>> = (0..DISTINCT)
        .map(|i| {
            let mut b = ops.clone();
            b[0] = decode(0x91000000u32 | ((i as u32 & 0xfff) << 10)).unwrap();
            b
        })
        .collect();
    let mut ext = BlockCache::new_extended(1024);
    let cold_start = Instant::now();
    for (i, b) in distinct_blocks.iter().enumerate() {
        let mut cpu = init(0);
        cpu.set_pc(BASE + (i as u64) * 256).unwrap();
        ext.run_keyed(cpu.pc(), 1, b, &mut cpu, N as u64)
            .map_err(|e| format!("{e:?}"))?;
    }
    let cold_elapsed = cold_start.elapsed();
    let mut warm_times = Vec::with_capacity(REPEATS);
    for _ in 0..REPEATS {
        let t = Instant::now();
        let mut sum = 0u64;
        for (i, b) in distinct_blocks.iter().enumerate() {
            let mut cpu = init(0);
            cpu.set_pc(BASE + (i as u64) * 256).unwrap();
            ext.run_keyed(cpu.pc(), 1, b, &mut cpu, N as u64)
                .map_err(|e| format!("{e:?}"))?;
            sum = sum.wrapping_add(cpu.read(x0, Width::X64));
        }
        black_box(sum);
        warm_times.push(t.elapsed());
    }
    let es = ext.stats();
    println!(
        "extended_512_cold: {:.1} ns/block (slabs={}, arena={} KiB)",
        cold_elapsed.as_secs_f64() * 1e9 / DISTINCT as f64,
        ext.slab_count(),
        ext.arena_bytes() / 1024
    );
    println!(
        "extended_512_warm: {:.1} ns/block (hits={}, misses={}, evictions={})",
        median(&mut warm_times).as_secs_f64() * 1e9 / DISTINCT as f64,
        es.hits,
        es.misses,
        es.evictions
    );

    // Realistic DBT workload: 200-iteration loop with ADDS/SUBS, EOR, LDR/STR, B.NE + chaining.
    let loop_words: [u32; 9] = [
        0xd280_0000, // MOVZ X0, #0 (sum)
        0xd280_1901, // MOVZ X1, #200 (count)
        // loop (idx 2):
        0xf900_03e0, // STR X0, [SP, #0]
        0xf940_03e2, // LDR X2, [SP, #0]
        0xca01_0042, // EOR X2, X2, X1
        0x8b02_0000, // ADD X0, X0, X2
        0xf100_0421, // SUBS X1, X1, #1
        0x54ff_ff61, // B.NE loop (idx 7 -> idx 2)
        0xd65f_03c0, // RET
    ];
    let loop_bytes: Vec<u8> = loop_words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let sp = Reg::new(31, Reg31Role::StackPointer).unwrap();
    let lr = Reg::new(30, Reg31Role::Zero).unwrap();
    let mut dbt_mem = GuestMemory::new();
    dbt_mem
        .map(BASE, loop_bytes.len(), Perms::READ_EXECUTE, &loop_bytes)
        .map_err(|e| format!("{e:?}"))?;
    dbt_mem
        .map(0x20000, 64, Perms::READ_WRITE, &[0u8; 64])
        .map_err(|e| format!("{e:?}"))?;
    let init_dbt = || {
        let mut c = CpuState::default();
        c.set_pc(BASE).unwrap();
        c.write(sp, Width::X64, 0x20000);
        c.write(lr, Width::X64, SENTINEL);
        c
    };
    let mut ref_t = Vec::new();
    let mut dbt_t = Vec::new();
    let mut engine = a64_runtime::guest_dbt::DbtEngine::new();
    let mut ref_cpu = init_dbt();
    let expected = a64_runtime::guest_dbt::run_dbt_ref(&mut ref_cpu, &mut dbt_mem, SENTINEL, 5000)
        .map_err(|e| format!("{e:?}"))?;
    let mut warm_cpu = init_dbt();
    let cold_rep = engine
        .run(&mut warm_cpu, &mut dbt_mem, SENTINEL, 5000)
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(cold_rep.x0, expected.x0);
    assert_eq!(cold_rep.instructions, expected.instructions);
    let mut warm_cpu2 = init_dbt();
    let warm_rep = engine
        .run(&mut warm_cpu2, &mut dbt_mem, SENTINEL, 5000)
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(warm_rep.x0, expected.x0);
    for _ in 0..REPEATS {
        let t0 = Instant::now();
        for _ in 0..100 {
            let mut c = init_dbt();
            black_box(
                a64_runtime::guest_dbt::run_dbt_ref(&mut c, &mut dbt_mem, SENTINEL, 5000).unwrap(),
            );
        }
        ref_t.push(t0.elapsed());
        let t1 = Instant::now();
        for _ in 0..100 {
            let mut c = init_dbt();
            black_box(engine.run(&mut c, &mut dbt_mem, SENTINEL, 5000).unwrap());
        }
        dbt_t.push(t1.elapsed());
    }
    println!(
        "dbt_loop_ref: {:.1} ns ({} guest insts, median over {REPEATS}×100)",
        median(&mut ref_t).as_secs_f64() * 1e9 / 100.0,
        expected.instructions
    );
    println!(
        "dbt_loop_warm_chained: {:.1} ns (warm_native_entries={}, cold_chained_links={}, slabs={})",
        median(&mut dbt_t).as_secs_f64() * 1e9 / 100.0,
        warm_rep.native_entries,
        cold_rep.chained_links,
        engine.slab_count()
    );
    Ok(())
}
