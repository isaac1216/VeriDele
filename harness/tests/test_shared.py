"""Static build, launch, initialization and statistics checks with synthetic inputs."""

import csv
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import harness.public_init as init
from harness.run import BATCH, launch


class SharedTests(unittest.TestCase):
    def test_smoke_never_launches_formal_batch(self):
        from harness.run import main
        with patch("sys.argv", ["run", "--smoke"]), patch("harness.run.os.name", "posix"), \
                patch("harness.run.subprocess.run") as invoke, patch("harness.run.launch") as batch:
            main()
            batch.assert_not_called()
            self.assertEqual(invoke.call_args.args[0], ["bash", "scripts/smoke.sh"])
            self.assertTrue(invoke.call_args.kwargs["check"])

    def test_single_thread_build_features(self):
        import os
        import runpy

        script = Path(__file__).parents[2] / "scripts/check_build.py"
        with patch.dict(os.environ, VD_COMPILE_LOG="unused"):
            check = runpy.run_path(str(script))["check_features"]
        cfg = [
            "--cfg",
            'feature="std"',
            "--check-cfg",
            'cfg(feature, values("parallel", "asm"))',
        ]
        check("delegatable_credentials", cfg)
        check("ark_ff", cfg + ["--cfg", 'feature="asm"'])
        check("ark_ff", cfg + ['--cfg=feature="asm"'])
        with self.assertRaises(SystemExit):
            check("ark_ff", cfg)
        with patch("platform.machine", return_value="x86_64"):
            check(
                "curve25519_dalek", cfg + ["--cfg", 'curve25519_dalek_backend="simd"']
            )
            with self.assertRaises(SystemExit):
                check(
                    "curve25519_dalek",
                    cfg + ["--cfg", 'curve25519_dalek_backend="serial"'],
                )
        for crate, flag in [
            ("delegatable_credentials", "parallel"),
            ("ark_ff", "parallel"),
            ("ark_ec", "parallel"),
            ("ark_bls12_381", "asm"),
        ]:
            args = cfg + ["--cfg", 'feature="asm"'] if crate == "ark_ff" else cfg
            with self.assertRaises(SystemExit):
                check(crate, args + ["--cfg", f'feature="{flag}"'])
            with self.assertRaises(SystemExit):
                check(crate, args + [f'--cfg=feature="{flag}"'])

    def test_e5_has_one_initialization_block(self):
        with self.assertRaises(ValueError):
            init.sample("E5", 2, "VeriDele", None, 10)

    def test_block_intervals(self):
        from harness.analysis.paired import paired_stats

        zero = [dict(v=0)] * 10
        data = [dict(v=r) for r in range(10)]
        result = paired_stats(data, zero, "v")
        self.assertEqual(
            [result[k] for k in ("n", "block_n", "block_1", "block_5")],
            [10, 5, 0.5, 8.5],
        )
        self.assertEqual(result["delta"], result["block_delta"])
        self.assertLess(result["block_low"], result["low"])
        blank = [dict(v=None)] * 10
        tasks = paired_stats([data, blank, zero], [zero, blank, zero], "v", True)
        self.assertEqual(
            [tasks[k] for k in ("n", "block_n", "delta", "block_delta")],
            [2, 5, 2.25, 2.25],
        )
        self.assertIsNone(paired_stats([blank], [blank], "v", True)["block_low"])
        with self.assertRaises(ValueError):
            paired_stats(data[:-1], zero[:-1], "v")

    def test_reject_missing_repeated_wrong_block_and_zero(self):
        row = init.sample("E1", 1, "VeriDele", None, 100)
        for rows in ([], [row, row], [dict(row, block=2)], [dict(row, init_ns=0)]):
            with self.assertRaises(ValueError):
                init.check(rows, "E1", 1, [("VeriDele", None)])

    def test_e5_init_export(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "summary").mkdir()
            raw = base / "raw/decisions"
            raw.mkdir(parents=True)
            (raw / "init-1.json").write_text(
                json.dumps([init.sample("E5", 1, "VeriDele", None, 1250000)])
            )
            init.summarize_e5(base)
            with (base / "summary/E5_init.csv").open(encoding="utf-8-sig") as f:
                [row] = csv.DictReader(f)
            self.assertEqual(
                (row["samples"], row["mean_ms"], row["sd_ms"]), ("1", "1.25", "")
            )

    def test_batch(self):
        with tempfile.TemporaryDirectory() as tmp, patch(
            "harness.run.subprocess.run"
        ) as run, patch("builtins.print"):
            root = Path(tmp).resolve()
            uid = "20260101_0123456789ab"
            launch(root, BATCH, uid, "0123456789ab")
            self.assertEqual(
                [c.kwargs["env"]["VD_EXPERIMENT"] for c in run.call_args_list],
                ["e5", "e1", "e2", "e3", "e4"],
            )
            for exp in BATCH:
                path = (
                    root / "results" / f"paper-{exp}" / uid / "metadata/revision.json"
                )
                self.assertEqual(
                    json.loads(path.read_text())["config"], f"configs/{exp}.toml"
                )
            with self.assertRaises(FileExistsError):
                launch(root, BATCH, uid, "0123456789ab")
            self.assertEqual(run.call_count, 5)

    def test_fail_fast(self):
        with tempfile.TemporaryDirectory() as tmp, patch(
            "harness.run.subprocess.run"
        ) as run, patch("builtins.print"):
            root = Path(tmp).resolve()
            uid = "20260101_0123456789ab"
            run.side_effect = subprocess.CalledProcessError(1, "test")
            with self.assertRaises(subprocess.CalledProcessError):
                launch(root, BATCH, uid, "0123456789ab")
            self.assertEqual(run.call_count, 1)
            self.assertFalse((root / "results/paper-e1").exists())
