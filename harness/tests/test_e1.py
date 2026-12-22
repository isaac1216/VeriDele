"""Unit tests for E1 workload planning and wire-size accounting."""
import unittest
from collections import Counter
from harness.analysis.e1 import expected_size, metrics, panels, setup_table
from harness.experiments.e1_params import AXES, INDEPENDENT, SHARED, SCHEMES, plan


class PaperE1(unittest.TestCase):
    def test_plan(self):
        work = plan()
        self.assertEqual(work['steps'], [[i % 5, (i ^ 1) + 1] for i in range(50)])
        points = work['conditions']
        self.assertEqual(AXES['N'], list(range(16, 257, 16)))
        for axis in ('k', 'F', 'D'):
            self.assertEqual(AXES[axis], list(range(1, 17)))
        self.assertEqual(len(points), 62)
        self.assertEqual(sum(len(p['arms']) for p in points.values()), 171)
        self.assertEqual(sum(len(p['arms']) * p['F'] * p['R'] for p in points.values()), 20550)
        for key, p in points.items():
            self.assertEqual((p['Q'], p['U'], p['B'], p['h_D']), (128, 50000, 8, 8))
            if key.startswith('F'):
                self.assertEqual((p['k'], p['D'], p['Qmax']), (5, 1, 4096))
                self.assertEqual(list(p['arms']), [SHARED, INDEPENDENT])
            else:
                self.assertEqual(p['F'], 1)
                self.assertEqual(p['Qmax'], 512)
                self.assertLessEqual(p['D'], 1 << p['h_D'])
                self.assertEqual(list(p['arms']), SCHEMES[:1] if key.startswith('D') else SCHEMES)
                self.assertTrue(all(edges == p['arms'][SCHEMES[0]] for edges in p['arms'].values()))
            for edges in p['arms'].values():
                self.assertEqual(sum(not e['depth'] for e in edges), p['F'])
                for i, e in enumerate(edges, 1):
                    self.assertLess(e['parent'], i)
                    self.assertTrue(5 <= e['tools'] <= p['N'])
                    self.assertTrue(p['R'] <= e['quota'] <= p['Qmax'])
                    if e['parent']:
                        parent = edges[e['parent']-1]
                        self.assertEqual(e['depth'] + 1, parent['depth'])
                        for field in ('upper', 'tools', 'quota'):
                            self.assertLessEqual(e[field], parent[field])

    def test_fork_budget(self):
        points = plan()['conditions']
        for f in AXES['F']:
            point = points[f'F{f}']
            arms = point['arms']
            self.assertEqual(len(arms[SHARED]), 4 + f)
            self.assertEqual(len(arms[INDEPENDENT]), 5 * f)
            # Even after truncation, every shared ancestor needs enough full blocks.
            self.assertEqual(point['Q'] % point['B'], 0)
            for ancestor in arms[SHARED][:4]:
                self.assertGreaterEqual(ancestor['quota'] // point['B'],
                                        f * (point['Q'] // point['B']))
            for arm, edges in arms.items():
                self.assertEqual(sum(e['parent'] == 0 for e in edges), 1 if arm == SHARED else f)
                for depth, slack in enumerate([0, 16, 36, 56, 76]):
                    total = sum(e['quota'] for e in edges if e['depth'] == depth)
                    self.assertEqual(total, f * 128 + slack)
                for leaf in [e for e in edges if e['depth'] == 0]:
                    self.assertEqual((leaf['quota'], leaf['tools'], leaf['upper']), (128, 5, 50000))

    def test_panel_keys(self):
        records = list(panels())
        self.assertEqual(Counter(row[0] for row in records),
                         dict(a=64, b=64, c=47, d=48, e=64, f=64, g=47, h=48))
        self.assertEqual(len({(p, x, label) for p, _, x, _, _, label, _ in records}), 446)
        self.assertEqual(len({(p, label) for p, _, _, _, _, label, _ in records}), 28)
        points = plan()['conditions']
        for panel, axis, x, key, arm, label, metric in records:
            self.assertEqual(points[key][axis], x)
            self.assertIn(arm, points[key]['arms'])
            phase = 'proving' if panel in 'abcd' else 'verify'
            if axis in ('N', 'k'):
                self.assertEqual((label, metric), (arm, f'{phase}_avg_ms'))
            elif axis == 'F':
                self.assertEqual(arm, SHARED)
                self.assertFalse(x == 1 and label == 'Sibling Leaves')
                self.assertEqual(metric, {'First Leaf': f'first_leaf_{phase}_ms',
                                          'Sibling Leaves': f'sibling_first_{phase}_ms',
                                          'Subsequent': f'subsequent_{phase}_ms'}[label])
            else:
                self.assertEqual(arm, 'VeriDele')
                self.assertEqual(metric, {'First': f'first_{phase}_ms',
                                          'Subsequent': f'subsequent_{phase}_ms',
                                          'Average': f'{phase}_avg_ms'}[label])

    def test_setup_table(self):
        work = plan()
        self.assertEqual(work['setup_points'], dict(N=[16, 128, 256], k=[1, 5, 16],
                                                    F=[1, 8, 16], D=[1, 8, 16]))
        lookup = {}
        for key, point in work['conditions'].items():
            for arm in point['arms']:
                lookup[key, arm, 'setup_ms'] = dict(mean=7, ci_low=6, ci_high=8, n=10)
                lookup[key, arm, 'comm_bytes_per_call'] = dict(mean=375)
                if arm not in SCHEMES[1:]:
                    lookup[key, arm, 'handoff_bytes'] = dict(mean=1250)
        rows = list(setup_table(work, lookup))
        self.assertEqual(Counter(r['axis'] for r in rows), dict(N=12, k=12, F=6, D=3))
        self.assertEqual(len({(r['axis'], r['x'], r['arm']) for r in rows}), 33)
        for row in rows:
            axis, arm = row['axis'], row['arm']
            self.assertEqual(work['conditions'][row['condition']][axis], row['x'])
            self.assertEqual(row['handoff_kb'], None if arm in SCHEMES[1:] else 1.25)
            self.assertEqual((row['setup_ms'], row['comm_bytes_per_call']), (7, 375))
            if axis == 'F':
                self.assertIn(arm, (SHARED, INDEPENDENT))
            if axis == 'D':
                self.assertEqual(arm, 'VeriDele')

    def test_wire_accounting(self):
        points = plan()['conditions']
        for d in AXES['D']:
            p = points['center' if d == 1 else f'D{d}']
            self.assertEqual(expected_size(p, True, True, True, 1), 8934)
            self.assertEqual(expected_size(p, False, False, False, 0), 266)
            self.assertEqual(expected_size(p, False, False, True, 1), 2452)
        for f in AXES['F']:
            self.assertEqual(expected_size(points[f'F{f}'], True, True, True, 1), 9414)

    def test_pairing_holder_keys_counted_once(self):
        calls = [dict(r=r, size=50, prepare_ns=1, verify_ns=2) for r in (1, 2)]
        for arm in SCHEMES[2:]:
            result = metrics(dict(arm=arm, calls=calls, separate_keygen_ns=10**6,
                                  hops=[dict(native_ns=2*10**6), dict(native_ns=3*10**6)]))
            self.assertEqual(result['setup_ms'], 6)
            self.assertIsNone(result['cached_hops'])
            self.assertIsNone(result['handoff_bytes'])
            self.assertIsNone(result['sibling_first_proving_ms'])
            self.assertIsNone(result['sibling_first_verify_ms'])

    def test_first_leaf_siblings_and_subsequent(self):
        calls = [dict(r=i // 3 + 1, size=100 * i, cached_hops=0,
                      prepare_ns=t * 10**6, verify_ns=t * 2 * 10**6)
                 for i, t in enumerate([10, 3, 5, 1, 1, 1])]
        result = metrics(dict(arm=SHARED, calls=calls, separate_keygen_ns=0,
                              hops=[dict(native_ns=1, handoff_bytes=1)]))
        self.assertEqual(result['comm_bytes_per_call'], 250)
        for phase, scale in [('proving', 1), ('verify', 2)]:
            self.assertEqual(result[f'first_leaf_{phase}_ms'], 10 * scale)
            self.assertEqual(result[f'sibling_first_{phase}_ms'], 4 * scale)
            self.assertEqual(result[f'first_{phase}_ms'], 6 * scale)
            self.assertEqual(result[f'subsequent_{phase}_ms'], scale)
            self.assertEqual(result[f'{phase}_avg_ms'], 3.5 * scale)

    def test_tree_denominators(self):
        calls = [dict(r=r, size=1, cached_hops=0, prepare_ns=10**6, verify_ns=v*10**6)
                 for r, v in [(1, 7), (1, 3), (2, 2), (2, 2)]]
        result = metrics(dict(arm=SHARED, calls=calls, separate_keygen_ns=0,
                              hops=[dict(native_ns=8*10**6, handoff_bytes=1)]))
        self.assertEqual(result['setup_per_leaf_ms'], 4)
        self.assertEqual(result['first_verify_ms'], 5)
        self.assertEqual(result['online_avg_ms'], 4.5)
        self.assertEqual(result['inclusive_avg_ms'], 6.5)
