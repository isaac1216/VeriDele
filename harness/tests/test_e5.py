"""Tests for E5 case generation, reference decisions, and snapshot auditing."""

from collections import Counter
import csv
import json
from pathlib import Path
import tempfile
import unittest

from harness.e5.generate_cases import verify, digest, validate, CONTROL_COUNTS, C
from harness.e5.model import predict
from harness.e5.plaintext import numbers, topology
from harness.e5.decisions import freeze
from harness.e5.decision_results import check_step, summarize, evidence, smoke_cases


class E5Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = verify()
        cls.by_id = {r["case_id"]: r for r in cls.rows}

    def test_smoke_is_paired_and_separate(self):
        cases = smoke_cases(self.rows)
        self.assertEqual(len(cases), 133)
        controls = {x["case_id"] for x in cases if x["kind"] == "control"}
        self.assertEqual(len(controls), 58)
        self.assertEqual({x["control_id"] for x in cases}, controls)
        self.assertEqual(cases, [x for x in self.rows if x["control_id"].split("-")[1] == "1"])
        self.assertEqual(sum(x["domains"] > 1 for x in cases), 13)
        self.assertTrue(any(x["retain"] for x in cases))

    def test_unused_dimension_remains_in_request_only(self):
        for i, width in enumerate((2, 4, 8), 1):
            x = self.by_id[f"A10-{i}-1"]
            self.assertEqual(x["mask"], (1 << width) - 1)
            self.assertEqual(x["claimed"], (1 << (width - 1)) - 1)
            self.assertEqual((x["expected"], x["reasons"], x["violations"]),
                             ("reject", "Encoding", "unused_dimension"))
        for i, width in enumerate((2, 4), 1):
            x = self.by_id[f"B8-{i}-1"]
            self.assertEqual((x["mask"], x["claimed"]), (1 << (width - 1), 0))
            self.assertEqual((x["expected"], x["reasons"]), ("reject", "Encoding"))

    def test_inventory(self):
        controls = {r["case_id"] for r in self.rows if r["kind"] == "control"}
        self.assertEqual(Counter(k[0] for k in controls), CONTROL_COUNTS)
        self.assertEqual(len(controls), 160)
        self.assertEqual(len({x["scene"] for x in self.rows}), 58)
        self.assertEqual(
            Counter(x["kind"] for x in self.rows),
            dict(control=160, single=170, combined=40),
        )
        self.assertEqual(
            Counter(x["case_id"][0] for x in self.rows if x["kind"] != "control"),
            dict(A=33, B=27, C=60, D=57, E=33),
        )
        self.assertEqual(
            controls, {r["control_id"] for r in self.rows if r["kind"] != "control"}
        )
        self.assertEqual({r["l"] for r in self.rows}, set(C["dimensions"]))
        self.assertEqual({r["f"] for r in self.rows if r["f"] > 1}, set(C["branches"]))
        for x in self.rows:
            self.assertEqual(x["seed"], self.by_id[x["control_id"]]["seed"])
            self.assertEqual(len(numbers(x["values"])), x["l"])
            self.assertEqual(
                x["prefix_steps"],
                len(x["receipts"].split(":")) if x["prefix_steps"] else 0,
            )

    def test_rules_do_not_consume_labels(self):
        for x in self.rows:
            y = dict(
                x,
                scene=None,
                expected="?",
                kind=None,
                reasons=None,
                violations=None,
                delta=None,
                counts=None,
                case_id=None,
            )
            self.assertEqual(predict(x), predict(y))
        with self.assertRaisesRegex(ValueError, "oracle drift"):
            validate([dict(self.rows[0], expected="reject"), *self.rows[1:]])
        x = self.by_id["B11-1-1"]
        self.assertEqual(predict(dict(x, upper=11))["expected"], "accept")
        self.assertEqual(
            predict(dict(self.by_id["A3-1-1"], tools=4))["expected"], "accept"
        )

    def test_shared_ancestors(self):
        for x in self.rows:
            if not x["collision"]:
                continue
            self.assertEqual(x["seq"], 9)
            self.assertEqual(x["mask"], 0)
            self.assertEqual(numbers(x["counts"]), [8] * x["f"])
            self.assertEqual(
                numbers(x["path_used"])[: x["split"]], [8 * x["f"]] * x["split"]
            )
            if x["scene"] in ("E5/C3", "E5/C4", "E5/C5"):
                self.assertEqual(
                    x["violations"].split(":")[0], "ancestor." + str(x["split"])
                )
                self.assertEqual(
                    numbers(x["trunk"]),
                    [8 * x["f"] + 8] * (x["split"] - 1) + [8 * x["f"]],
                )
            else:
                self.assertIn("occupied_slot", x["violations"])
                if x["kind"] == "single":
                    self.assertEqual(
                        predict(dict(x, collision=0))["expected"], "accept"
                    )

    def test_domains(self):
        dual = [r for r in self.rows if r["domains"] == 2]
        self.assertEqual(len(dual), 33)
        for x in dual:
            paths, *_ = topology(x)
            self.assertTrue(set(paths[0]).isdisjoint(paths[1]))
        x = self.by_id["D10-1-0"]
        self.assertEqual(x["receipts"], "-:-:Ok:State")
        self.assertEqual(x["counts"], "1:2")
        self.assertEqual(
            predict(dict(x, prefix=x["prefix"] + ";root/1"))["violations"],
            "root_revoked",
        )
        self.assertEqual(self.by_id["C10-1-0"]["counts"], "8:8")
        self.assertEqual(self.by_id["B10-1-0"]["mask"], 3)
        self.assertEqual(self.by_id["E10-1-1"]["reasons"], "Domain")

    def test_interleavings_and_ack(self):
        for name in ("C12", "D11"):
            x = self.by_id[name + "-3-1"]
            self.assertEqual(x["prefix_steps"], 9)
            self.assertEqual(x["counts"], "9" if name == "C12" else "8")
            self.assertEqual(x["delta"], "unchanged")
        self.assertTrue(self.by_id["D9-1-0"]["receipts"].endswith(":CapExceeded"))
        self.assertTrue(self.by_id["D9-1-1"]["receipts"].endswith(":Ok"))
        for case, effect in (
            ("E11-1-1", "lost"),
            ("E11-2-1", "wrong"),
            ("E12-1-1", "error"),
        ):
            self.assertTrue(self.by_id[case]["prefix"].endswith("/" + effect))
        for name in ("E11", "E12"):
            self.assertEqual(self.by_id[name + "-1-0"]["counts"], "2")
            self.assertEqual(self.by_id[name + "-1-1"]["counts"], "1")

    def test_denied_revocations_do_not_block_the_leaf(self):
        x = self.by_id["D8-1-0"]
        self.assertEqual(
            x["receipts"], "ParentUnregistered:-:ParentMismatch:BadSignature"
        )
        self.assertEqual(x["expected"], "accept")
        self.assertEqual(self.by_id["D8-1-1"]["violations"], "root_revoked")
        self.assertEqual(self.by_id["D12-1-0"]["now"], x["expiry"] + x["freshness"])

    def test_receipt_binding(self):
        x = self.by_id["D10-1-1"]
        packets = {}

        def step(d, key):
            op = f"root/{d}"
            p = dict(
                operation=op,
                request_id=key,
                domain=str(d),
                actual="accept",
                reason_code="Ok",
            )
            check_step(x, op, "Ok", p, op + " receipt=" + key + "0100", packets)

        step(0, "a" * 64)
        step(1, "a" * 64)
        with self.assertRaises(ValueError):
            step(1, "b" * 64)

    def test_snapshot_and_continuity(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            (out / "snapshots").mkdir()
            name = "snapshots/sample-0.txt"

            def sample(after, actual="accept"):
                (out / name).write_text(
                    "[before]\n[after]\n"
                    + after
                    + "[expected]\n"
                    + after
                    + "[evidence]\nexample\n"
                )
                h = digest(after.encode())
                return dict(
                    case_id="sample",
                    domain="0",
                    before=digest(b""),
                    after=h,
                    expected_state=h,
                    evidence=name,
                    state_ok="1",
                    actual=actual,
                )

            self.assertTrue(evidence(out, sample("V0/count=1\n"), 0, digest(b""))[0])
            self.assertFalse(evidence(out, sample("V1/count=1\n"), 0, digest(b""))[0])
            self.assertFalse(
                evidence(out, sample("V0/count=1\n", "reject"), 0, digest(b""))[0]
            )
            with self.assertRaises(ValueError):
                evidence(out, sample(""), 0, "invalid")

    def test_missing_run_cannot_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "metadata").mkdir()
            freeze(base)
            self.assertTrue((base / "metadata/E5_model.py").is_file())
            with self.assertRaises(RuntimeError):
                summarize(base)
            self.assertEqual(
                json.loads((base / "summary/E5_status.json").read_text())["status"],
                "FAIL",
            )
            with (base / "summary/E5.csv").open(encoding="utf-8-sig") as f:
                self.assertEqual(
                    list(csv.reader(f))[-1], ["Total", "160", "210", "NA", "NA", "NA"]
                )
