import unittest
from collections import Counter
from unittest.mock import patch

from harness.analysis import e2
from harness.experiments.e1_params import SCHEMES
from harness.experiments.e2_sessions import E2_LENGTHS, plan
from harness.public_init import ROUNDS


def fixture(p, scheme='VeriDele'):
    """Synthetic timing record for checking metric denominators."""
    calls = []
    for r, (tool, _) in enumerate(p['steps'], 1):
        switch = (r - 1) % 8 == 0
        mask = int({'increasing': True, 'decreasing': r == 1, 'mixed': r % 2 == 1}[p['history']])
        c = dict(tool=tool, r=r, prepare_ns=10**6, verify_ns=r * 10**6, size=100)
        if scheme == 'VeriDele':
            c.update(mask=mask, switch=switch,
                     size=266 + 970 * switch + 1216 * mask + 1280 * (r <= 5))
        calls.append(c)
    return dict(arm=scheme, calls=calls, hops=[dict(native_ns=10**6)], separate_keygen_ns=0)


class PaperE2(unittest.TestCase):
    def test_design(self):
        points = plan()['conditions']
        self.assertEqual(E2_LENGTHS, (1, 2, 4, 6, 8, 10, 16, 20, 30, 40, 50))
        self.assertEqual(len(points), 33)
        self.assertEqual(sum(len(p['arms']) * p['R'] for p in points.values()) * ROUNDS, 22440)
        for p in points.values():
            self.assertEqual(list(p['arms']), SCHEMES)
            self.assertEqual([p[k] for k in ('N', 'k', 'Q', 'U', 'L', 'D', 'F', 'Qmax', 'B', 'h_D')],
                             [128, 5, 128, 50000, 1, 1, 1, 512, 8, 8])
            self.assertEqual([t for t, _ in p['steps']], [i % 5 for i in range(p['R'])])
            self.assertEqual(sorted(v for _, v in p['steps']), list(range(1, p['R'] + 1)))
            for edges in p['arms'].values():
                self.assertEqual(len(edges), 5)
                self.assertEqual(edges[-1]['quota'], 128)
            values = e2.metrics(fixture(p), p)
            self.assertEqual(values['switch_count'], (p['R'] - 1) // 8)
            self.assertEqual(values['online_avg_ms'], (p['R'] + 3) / 2)
            self.assertAlmostEqual(values['inclusive_avg_ms'], values['online_avg_ms'] + 1 / p['R'])
            self.assertEqual(values['subsequent_online_ms'] is None, p['R'] == 1)
            self.assertEqual(values['switch_verify_ms'] is None, p['R'] <= 8)
            self.assertIsNone(e2.metrics(fixture(p, 'DAC'), p)['switch_count'])

    def test_strata(self):
        for history, proofs in [('increasing', 50), ('decreasing', 1), ('mixed', 25)]:
            p = plan()['conditions'][history + '_R50']
            a = fixture(p)
            values = e2.metrics(a, p)
            self.assertEqual(values['proof_count'], proofs)
            self.assertEqual((values['within_count'], values['switch_count']), (43, 6))
            self.assertEqual(values['subsequent_verify_ms'], 26)
            groups = e2.switch_groups(a, p)
            if history == 'mixed':
                self.assertFalse(groups)
                continue
            self.assertEqual(groups['within']['calls_per_round'], 39)
            self.assertEqual(groups['switch']['calls_per_round'], 6)
            self.assertEqual(groups['within']['bytes'], 1482 if proofs == 50 else 266)
            self.assertEqual(groups['switch']['bytes'], 2452 if proofs == 50 else 1236)
            a['calls'][8]['mask'] ^= 1
            with self.assertRaises(ValueError):
                e2.switch_groups(a, p)

    def test_export_contract(self):
        # Exercise the table builder in memory only. No raw files or CSVs are written.
        rows = {}
        def observations():
            for p in plan()['conditions'].values():
                for scheme in SCHEMES:
                    a = fixture(p, scheme)
                    for r in range(1, ROUNDS + 1):
                        yield dict(a, round=r, block=(r + 1) // 2, position=0), p

        with patch.object(e2, 'read_trials', return_value=observations()), patch.object(
                e2, 'save', side_effect=lambda _, name, data: rows.update({name: data})):
            e2.summarize(None)
        self.assertEqual(len(rows['E2']), 132)
        self.assertEqual(len(rows['E2_rounds']), 1320)
        self.assertEqual(len(rows['E2_history']), 12)
        self.assertEqual(len(rows['E2_switch']), 4)
        self.assertEqual(len(rows['E2_switch_pairs']), 8)
        self.assertEqual(len(rows['E2_sessions']), 132)
        for panel, metric in [('a', 'online_avg_ms'), ('b', 'inclusive_avg_ms')]:
            data = [r for r in rows['E2_sessions'] if r['panel'] == panel]
            curves = ['CapAgent', 'FDAAC-CR', 'DAC', 'VeriDele-Increasing',
                      'VeriDele-Mixed', 'VeriDele-Decreasing']
            self.assertEqual(Counter(r['curve'] for r in data), {name: 11 for name in curves})
            for row in data:
                self.assertEqual((row['metric'], row['n'], row['block_n']), (metric, 10, 5))
                if row['scheme'] != 'VeriDele':
                    self.assertEqual(row['history'], 'mixed')
                self.assertAlmostEqual(row['mean'], (row['x'] + 3) / 2 +
                                       (1 / row['x'] if panel == 'b' else 0))
