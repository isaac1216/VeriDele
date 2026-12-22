"""Tests for E3 ablation schedules, framing sizes, and summary output."""
import csv
import json
import tempfile
import unittest
from pathlib import Path

from harness.analysis.e3 import METRICS, metrics, summarize
from harness.experiments.e3_ablation import BOTH, MODES, NO_I, NO_II, NO_SV, V, events, order, plan
from harness.public_init import BLOCKS, rounds


def fixture(mode, p):
    return dict(mode=mode, holder_ns=1000000, issue_delegate_ns=2000000, receipt_ns=3000000,
                calls=[dict(request=req, prepare_ns=i * 1000000, verify_ns=2000000, ack_ns=9999999,
                            **events(mode, i, p)) for i, req in enumerate(p['steps'], 1)])


class TestE3(unittest.TestCase):
    def test_locked_design(self):
        p = plan()
        self.assertEqual(MODES, ['w/o Both', 'w/o Mech. I', 'w/o Mech. II', 'w/o SV-Agg', 'VeriDele'])
        self.assertEqual([p[k] for k in ('N','k','Q','U','B','Qmax','h_D','L','F','D','R')],
                         [128, 5, 128, 50000, 8, 512, 8, 4, 1, 1, 50])
        self.assertEqual((p['blocks'], p['warmups'], p['measured']), (5, [-1, 0], 2))
        self.assertEqual([e['parent'] for e in p['edges']], list(range(5)))
        self.assertEqual(p['steps'], [[i % 5] + [(i ^ 1) + 1] * 4 for i in range(50)])
        for i in range(1, 6):
            self.assertEqual(order(i), order(i + 5)[::-1])
        for m in MODES:
            self.assertEqual(sorted(order(i).index(m) for i in range(1, 11)), sorted(list(range(5))*2))

    def test_trigger_and_framing(self):
        p = plan()
        traces = {m: fixture(m, p)['calls'] for m in MODES}
        self.assertEqual([sum(c['mask'] == 15 for c in tr) for tr in traces.values()],
                         [50, 25, 50, 25, 25])
        self.assertEqual([sum(c['switch'] for c in tr) for tr in traces.values()], [0, 0, 7, 7, 7])
        for i, (sv, bp) in enumerate(zip(traces[V], traces[NO_SV])):
            self.assertEqual(sv['size'] - bp['size'], 3552 if i % 2 == 0 else 0)
        self.assertEqual(traces[V][0]['size'], 6227 + 73 + 1130 + 1280 + 4288)
        self.assertEqual(traces[NO_II][5]['size'], 6227 + 74 + 160 + 1280 + 736)
        self.assertEqual(traces[NO_I][5]['size'], 106 + 608)
        self.assertEqual(traces[BOTH][5]['size'], 6227 + 5*5056 + 4*1536 + 74 + 160 + 608 + 736)

    def test_all_calls_and_rejections(self):
        p = plan()
        x = fixture(NO_SV, p)
        y = metrics(x, p)
        self.assertEqual([y[k] for k in METRICS[:3]], [6, 25.5, 2])
        for key in ('mask', 'switch', 'size', 'cached_hops', 'sequence', 'request'):
            c = x['calls'][1]
            old, c[key] = c[key], -1
            with self.assertRaises(ValueError):
                metrics(x, p)
            c[key] = old
        x['calls'].pop()
        with self.assertRaises(ValueError):
            metrics(x, p)

    def test_table_and_paired_rounds(self):
        p = plan()
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            for name in ('raw', 'metadata', 'summary'):
                (base / name).mkdir()
            (base / 'metadata/e3-plan.json').write_text(json.dumps(p))
            for b in BLOCKS:
                with (base / f'raw/E3-{b}.jsonl').open('w') as f:
                    print(json.dumps(dict(block=b, init_ns=1)), file=f)
                    for r in rounds(b):
                        for pos, m in enumerate(order(r), 1):
                            a = dict(fixture(m, p), block=b, round=r, position=pos)
                            print(json.dumps(a), file=f)
            summarize(base)
            with (base / 'summary/E3.csv').open(encoding='utf-8-sig') as f:
                rows = list(csv.DictReader(f))
            self.assertEqual(list(rows[0]), ['variant', *METRICS])
            self.assertEqual([x['variant'] for x in rows], MODES)
            audit = json.loads((base / 'summary/E3_audit.json').read_text())
            self.assertEqual(len(audit['left_minus_right']), 20)
            diff = next(a for a in audit['left_minus_right'] if a['left'] == NO_SV and
                        a['metric'] == 'comm_B_per_call')
            self.assertEqual((diff['n'], diff['block_n']), (10, 5))
            self.assertAlmostEqual(diff['delta'], -1776)
            with (base / 'raw/E3-2.jsonl').open('a') as f:
                print('{}', file=f)
            with self.assertRaises(ValueError):
                summarize(base)
