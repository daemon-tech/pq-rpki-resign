import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

PIPELINE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PIPELINE))
import resign_pipeline as pipeline
import merkle_batch


class PipelineTests(unittest.TestCase):
    def test_relative_paths_preserved_without_basename_collisions(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "input"
            out = Path(temp) / "output"
            (root / "ca-a").mkdir(parents=True)
            (root / "ca-b").mkdir(parents=True)
            (root / "ca-a" / "same.roa").write_bytes(b"first")
            (root / "ca-b" / "same.roa").write_bytes(b"second")
            files = sorted(root.rglob("*.roa"))
            points = {p: p.parent for p in files}
            results = pipeline.run_tree(files, root, out, "original-copy", 1, 1, points,
                                        {}, {}, {})
            self.assertEqual([x[0] for x in results], ["ca-a/same.roa", "ca-b/same.roa"])
            self.assertEqual((out / "ca-a" / "same.roa").read_bytes(), b"first")
            self.assertEqual((out / "ca-b" / "same.roa").read_bytes(), b"second")

    def test_deterministic_key_assignment(self):
        with tempfile.TemporaryDirectory() as temp, mock.patch.object(pipeline, "KEYSTORE", Path(temp)):
            first = pipeline.ecdsa_key("ca:example")
            second = pipeline.ecdsa_key("ca:example")
            other = pipeline.ecdsa_key("ca:other")
        self.assertEqual(first.private_numbers().private_value, second.private_numbers().private_value)
        self.assertNotEqual(first.private_numbers().private_value, other.private_numbers().private_value)

    def test_sequential_parallel_equivalence_with_crypto_mocked(self):
        class InlinePool:
            def __init__(self, **kwargs):
                kwargs["initializer"](*kwargs["initargs"])
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def map(self, fn, tasks, chunksize): return map(fn, tasks)

        def deterministic_sign(task):
            path, root, out, algorithm, ca_rel = task
            rel = path.relative_to(root)
            target = out / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            data = path.read_bytes() + b"|signed"
            target.write_bytes(data)
            return rel.as_posix(), len(data), "roa", 1, 1, None

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "in"
            (root / "ca").mkdir(parents=True)
            for i in range(5):
                (root / "ca" / f"{i}.roa").write_bytes(str(i).encode())
            files = sorted(root.rglob("*.roa"))
            points = {p: p.parent for p in files}
            with mock.patch.object(pipeline.concurrent.futures, "ProcessPoolExecutor", InlinePool), \
                 mock.patch.object(pipeline, "sign_one", side_effect=deterministic_sign):
                sequential = pipeline.run_tree(files, root, Path(temp) / "seq", "ecdsa-p256", 1, 2,
                                               points, {}, {}, {})
                parallel = pipeline.run_tree(files, root, Path(temp) / "par", "ecdsa-p256", 2, 2,
                                             points, {}, {}, {})
            self.assertEqual(sequential, parallel)
            self.assertTrue(pipeline.compare(Path(temp) / "seq", Path(temp) / "par",
                                             {p.relative_to(root).as_posix() for p in files})["identical_total_bytes"])

    def test_median_and_p95_statistics(self):
        stats = pipeline.timing_stats(list(range(1, 101)))
        self.assertEqual(stats["median_seconds"], 50.5)
        self.assertEqual(stats["p95_seconds"], 95)

    def test_merkle_batch_accounting_on_tiny_tree(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "a.roa").write_bytes(b"tiny original")
            report = merkle_batch.analyse(root, "fixed", 8, "manifest", 0, {}, True)
            result = report["algorithms"]["ML-DSA-44"]
            self.assertEqual(result["batches"], 1)
            self.assertEqual(result["inclusion_proof_bytes"], 0)
            self.assertEqual(result["batch_root_hash_bytes"], 32)
            self.assertEqual(result["batch_root_signature_bytes"], 2420)
            self.assertEqual(result["signed_with_batching_bytes"],
                             result["signed_without_batching_bytes"] + 32 + 2420
                             - result["per_object_pq_components_removed_bytes"])
            self.assertIn("ROAs", result["per_object_type_ratios"])


if __name__ == "__main__":
    unittest.main()
