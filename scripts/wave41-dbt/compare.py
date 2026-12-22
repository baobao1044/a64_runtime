"""Collect process-level medians from the exact existing Win64 block benchmark."""
import argparse
import json
import math
import re
import statistics
import subprocess
from pathlib import Path

METRICS = (
    "interpreter", "compile_per_call", "warm_cache", "extended_512_cold",
    "extended_512_warm", "dbt_loop_ref", "dbt_loop_warm_chained",
)


def parse(output):
    samples = {}
    for metric in METRICS:
        values = re.findall(rf"^{metric}: (\d+\.\d+) ns\b", output, re.M)
        if len(values) != 1:
            raise ValueError(f"expected one timing for {metric}, got {values!r}")
        result = float(values[0])
        if not math.isfinite(result) or result <= 0:
            raise ValueError(f"invalid timing for {metric}")
        samples[metric] = result
    checks = {
        r"^cache hits=(\d+), misses=(\d+), evictions=(\d+)$": (3500, 1, 0),
        r"^extended_512_warm: .*\(hits=(\d+), misses=(\d+), evictions=(\d+)\)$": (3584, 512, 0),
        r"^dbt_loop_ref: .*\((\d+) guest insts,": (1203,),
    }
    for pattern, expected in checks.items():
        check = re.search(pattern, output, re.M)
        if not check or tuple(map(int, check.groups())) != expected:
            raise ValueError(f"wrong benchmark counters: expected {expected}, got {output!r}")
    native = re.search(
        r"^dbt_loop_warm_chained: .*\(warm_native_entries=(\d+), cold_chained_links=(\d+), slabs=(\d+)\)$",
        output, re.M,
    )
    if not native or min(map(int, native.groups())) <= 0:
        raise ValueError(f"expected Win64 cached and chained execution, got {output!r}")
    return samples, dict(zip(("warm_native_entries", "cold_chained_links", "slabs"),
                             map(int, native.groups())))


def launch(executable, out_file):
    process = subprocess.run([str(executable)], cwd=executable.parent, text=True, encoding="utf-8",
                             capture_output=True, timeout=45, check=False)
    # Keep the benchmark's own vetted output, not shell environments.
    out_file.write_text(process.stdout + process.stderr, encoding="utf-8")
    if process.returncode or process.stderr:
        raise RuntimeError(f"{executable.name} failed; see {out_file.name}")
    return parse(process.stdout)


def describe(values):
    center = statistics.median(values)
    return {
        "median": round(center, 3),
        "mad": round(statistics.median(abs(v - center) for v in values), 3),
        "min": round(min(values), 3),
        "max": round(max(values), 3),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("baseline", "candidate", "out"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--pairs", type=int, choices=(4, 8, 12), default=12)
    args = parser.parse_args()
    paths = {role: getattr(args, role).resolve() for role in ("baseline", "candidate")}
    if paths["baseline"] == paths["candidate"]:
        raise ValueError("require two separately built executables")
    args.out.mkdir(parents=True, exist_ok=True)

    # Balance previous-process order on one physical hosted worker. The first
    # two process launches are audit-only bring-up, not timing samples.
    for role in ("baseline", "candidate"):
        launch(paths[role], args.out / f"warmup-{role}.txt")
    pairs = []
    for i in range(args.pairs):
        order = tuple(paths) if i % 2 == 0 else tuple(reversed(paths))
        timing, native = {}, {}
        for role in order:
            timing[role], native[role] = launch(
                paths[role], args.out / f"pair-{i + 1:02d}-{role}.txt")
        pairs.append({"order": order, "timing_ns": timing, "backend_counts": native})

    summary = {}
    for metric in METRICS:
        samples = {
            role: [p["timing_ns"][role][metric] for p in pairs] for role in paths
        }
        pct = [100 * (b / a - 1) for a, b in zip(samples["baseline"], samples["candidate"])]
        summary[metric] = {
            **{role: describe(values) for role, values in samples.items()},
            "paired_delta_percent": describe(pct),
            "baseline_first_delta_percent": describe(pct[::2]),
            "candidate_first_delta_percent": describe(pct[1::2]),
            "candidate_slower_pairs": sum(value > 0 for value in pct),
        }
    result = {"sample_unit": "ns reported by existing benchmark per its labeled workload",
              "pairs": pairs, "metrics": summary}
    (args.out / "comparison.json").write_text(json.dumps(result, indent=2) + "\n",
                                             encoding="utf-8")
    print("metric | baseline ns (MAD) | candidate ns (MAD) | paired delta % (A-first, B-first)")
    for key, row in summary.items():
        a, b, d = row["baseline"], row["candidate"], row["paired_delta_percent"]
        ab, ba = row["baseline_first_delta_percent"], row["candidate_first_delta_percent"]
        print(f"{key} | {a['median']:.1f} ({a['mad']:.1f}) | {b['median']:.1f} ({b['mad']:.1f})"
              f" | {d['median']:+.2f}% ({ab['median']:+.2f}%, {ba['median']:+.2f}%)")


if __name__ == "__main__":
    main()
