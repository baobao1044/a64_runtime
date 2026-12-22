import tempfile
import unittest
from pathlib import Path
from compare import METRICS, ValidationFailure, first_file, stats


class ComparisonTests(unittest.TestCase):
    def test_balanced_pair_deltas(self):
        pairs = []
        for i, (a, b) in enumerate(((100, 150), (200, 180), (100, 150), (200, 180))):
            pairs.append({"order": ["wave24", "wave39"] if not i % 2 else ["wave39", "wave24"],
                          "results": {"wave24": {"ns": dict.fromkeys(METRICS, a * 1_000_000)},
                                      "wave39": {"ns": dict.fromkeys(METRICS, b * 1_000_000)}}})
        for row in stats(pairs).values():
            self.assertEqual(row["wave24_ms"]["median"], 150)
            self.assertEqual(row["wave39_ms"]["median"], 165)
            self.assertEqual(row["paired_delta_ms"], {"median": 15, "mad": 35, "min": -20, "max": 50})
            self.assertEqual(row["wave24_first_delta_ms"]["median"], 50)
            self.assertEqual(row["wave39_first_delta_ms"]["median"], -20)

    def test_raw_input_directory_must_have_one_expected_file(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            with self.assertRaises(ValidationFailure):
                first_file(root, ("raw.zip",))
            candidate = root / "raw.zip"
            candidate.touch()
            self.assertEqual(first_file(root, ("raw.zip",)), candidate)
            (root / "unexpected").touch()
            with self.assertRaises(ValidationFailure):
                first_file(root, ("raw.zip",))


if __name__ == "__main__":
    unittest.main()
