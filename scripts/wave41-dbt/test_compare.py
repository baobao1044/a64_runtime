import unittest

from compare import METRICS, describe, parse

BENCH = """interpreter: 123.4 ns per 64-instruction call (median over 7×500)
compile_per_call: 567.8 ns per 64-instruction call (median over 7×500)
warm_cache: 90.1 ns per 64-instruction call (median over 7×500)
cache hits=3500, misses=1, evictions=0
extended_512_cold: 234.5 ns/block (slabs=2, arena=128 KiB)
extended_512_warm: 67.8 ns/block (hits=3584, misses=512, evictions=0)
dbt_loop_ref: 1901.2 ns (1203 guest insts, median over 7×100)
dbt_loop_warm_chained: 34.5 ns (warm_native_entries=1, cold_chained_links=2, slabs=1)
"""


class CompareTest(unittest.TestCase):
    def test_parse(self):
        result, counters = parse(BENCH)
        self.assertEqual(tuple(result), METRICS)
        self.assertEqual(result["dbt_loop_warm_chained"], 34.5)
        self.assertEqual(counters, {"warm_native_entries": 1, "cold_chained_links": 2, "slabs": 1})

    def test_reject_incorrect_or_unobserved(self):
        for a, b in (
            ("hits=3500", "hits=3499"),
            ("hits=3584", "hits=3583"),
            ("1203 guest", "1202 guest"),
            ("warm_native_entries=1", "warm_native_entries=0"),
            ("cold_chained_links=2", "cold_chained_links=0"),
            ("34.5 ns", "0.0 ns"),
            ("interpreter: 123.4", "interpreter: NaN"),
        ):
            with self.subTest(a=a), self.assertRaises(ValueError):
                parse(BENCH.replace(a, b))
        with self.assertRaises(ValueError):
            parse(BENCH + "interpreter: 789.0 ns\n")

    def test_variability(self):
        self.assertEqual(describe([99, 100, 102, 105, 140]),
                         {"median": 102, "mad": 3, "min": 99, "max": 140})


if __name__ == "__main__":
    unittest.main()
