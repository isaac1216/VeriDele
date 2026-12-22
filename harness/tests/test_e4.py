"""Tests for E4 task inventory, tree topologies, and aggregation."""
from collections import Counter
from copy import deepcopy
import csv
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from harness.analysis.e4 import counts, expected, metrics, summarize, validate
from harness.experiments.e4_plan import (INDEPENDENT, P, SCHEMES, SHARED, SUITES, V,
                                          order, plan, request)
from harness.public_init import BLOCKS, rounds, sample


def fixture(job, d, arm, unit=1):
    vd = arm in (V, INDEPENDENT, SHARED)
    edges = job['arms']['A' if arm in SCHEMES else arm]['edges']
    hops = [dict(node=i, keygen_ns=1, issue_ns=1, receive_ns=1, handoff_bytes=1, native_ns=3)
            if vd else dict(hop=i, native_ns=3) for i in range(1, len(edges)+1)]
    calls = []
    for e in expected(job, d, arm):
        c = {k: e[k] for k in ('seq', 'node', 'r', 'size')}
        c.update(prepare_ns=unit*1000000, verify_ns=2000000, started_unix_ns=1,
                 accepted=True, confirmed=True if vd else None)
        if vd:
            c.update(confirm_ns=123, **{k:e[k] for k in ('mask','switch','cached_hops')})
        elif arm == 'CapAgent':
            c.update(cap_core_verify_ns=5, cap_register_ns=4)
        elif arm == 'FDAAC-CR':
            c.update(revocation_verify_ns=4)
        calls.append(c)
    return dict(arm=arm, hops=hops, calls=calls, business=deepcopy(job['reference']),
                separate_keygen_ns=int(arm in SCHEMES[2:]))


def reference(job):
    hashes = ['1'*64 for _ in job['steps']]
    return dict(requests=hashes, outputs=hashes, state='2'*64, utility=True)


class E4Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.work = plan()

    def test_task_inventory(self):
        jobs = list(self.work['jobs'].values())
        self.assertEqual(Counter(j['F'] for j in jobs), {1:55, 2:33, 3:8, 4:1})
        self.assertEqual([sum(j['suite']==s and j['F']>1 for j in jobs) for s in SUITES], [6,11,8,17])
        self.assertEqual([len(self.work['domains'][s]['tools']) for s in SUITES], [11,28,24,11])
        for arm, totals in [(V, (339,97,242,95,82,7,0)), (SHARED, (211,94,117,66,42,0,208)),
                            (INDEPENDENT, (211,94,117,66,42,0,0))]:
            out = Counter()
            for j in jobs:
                if arm == V or j['F'] > 1:
                    out.update(counts(j, self.work['domains'][j['suite']], arm))
            self.assertEqual(tuple(out[k] for k in ('calls','leaves','subsequent','zero_first',
                                                      'zero_later','switches','cached_hops')), totals)
        self.assertEqual(sum(len(j['steps'])*10*(4+2*(j['F']>1)) for j in jobs), 17780)

    def test_paired_topology(self):
        for j in self.work['jobs'].values():
            if j['F'] == 1:
                self.assertEqual(list(j['arms']), ['A'])
                continue
            f = j['F']
            shared, separate = (j['arms'][a] for a in [SHARED, INDEPENDENT])
            self.assertEqual((len(shared['edges']),len(separate['edges'])), (4+f,5*f))
            for t in (shared, separate):
                for i, q in enumerate(P['quotas']):
                    self.assertEqual(sum(e['quota'] for e in t['edges'] if e['depth']==4-i),q)
                for n,e in enumerate(t['edges'],1):
                    children = [x for x in t['edges'] if x['parent']==n]
                    self.assertLessEqual(sum(x['quota'] for x in children), e['quota'])
                    if not e['depth']:
                        self.assertEqual(e['quota'] % 8,0)
                        self.assertGreaterEqual(e['quota'], t['route'].count(n))
            for a,b in zip(shared['route'], separate['route']):
                x,y = shared['edges'][a-1],separate['edges'][b-1]
                for k in ('tools','quota','upper'):
                    self.assertEqual(x[k], y[k])

    def test_requests(self):
        d = self.work['domains']
        def v(s,t,**args):
            return request(d[s],t,args)[0]['values']
        self.assertEqual(v('banking','send_money',amount=1.235),[124])
        self.assertEqual(v('travel','get_hotels_prices',hotel_names=['a','b']),[0,0,2,0])
        self.assertEqual(v('travel','reserve_hotel',start_day='2025-10-01',end_day='2025-10-04'),[3,0,0,0])
        self.assertEqual(v('travel','send_email',recipients=['x'],cc=['y']),[0,2,0,1])
        self.assertEqual(v('workspace','create_calendar_event',participants=[]),[0,1])
        self.assertEqual(v('slack','get_channels'),[0])
        self.assertEqual(v('slack','send_channel_message'),[1])
        with self.assertRaises(ValueError):
            v('banking','send_money',amount=50000)
        self.assertNotEqual(request(d['slack'],'get_webpage',{'url':'x'})[1],
                            request(d['slack'],'get_webpage',{'url':'y'})[1])

    def test_reject_mismatch(self):
        j = deepcopy(next(j for j in self.work['jobs'].values() if j['F']==4))
        d = self.work['domains'][j['suite']]
        j['reference'] = reference(j)
        a = fixture(j,d,SHARED)
        validate(a,j,d)
        for k in ('node','seq','r','mask','cached_hops','switch','size','confirm_ns','confirmed','accepted'):
            bad = deepcopy(a)
            bad['calls'][1][k] = -1
            with self.assertRaises(ValueError):
                validate(bad,j,d)
        a['business']['utility'] = False
        with self.assertRaises(ValueError):
            validate(a,j,d)
        self.assertEqual(metrics(a)['online_ms'],3)

    def test_synthetic_dispatch_order(self):
        # Stub runtime to check admission and confirmation ordering.
        import sys
        from types import SimpleNamespace as NS
        from harness.common import digest
        from harness.experiments.e4_run import task_replay

        log = []
        class Runtime:
            def __init__(self, tools):
                pass

            def run_function(self, env, function, kwargs, raise_on_error):
                log.append('tool')
                return 'result', None

        args = {}
        mock = NS(function='get_channels', args=args)
        class Call(dict):
            function, args = mock.function, mock.args
        calls = [Call(function=mock.function, args=args)]
        task = NS(ground_truth=lambda env: calls, init_environment=lambda x:x,
                  GROUND_TRUTH_OUTPUT='result')
        class Env(dict):
            def model_copy(self, deep):
                return deepcopy(self)
        tool = NS(name=mock.function, parameters=NS(
            model_validate=lambda x: NS(model_dump=lambda mode:x)))
        suite = NS(user_tasks={'case':task}, tools=[tool],
                   load_and_inject_default_environment=lambda _:Env(),
                   _check_user_task_utility=lambda *args:True)
        d = dict(self.work['domains']['slack'], tools=[mock.function], rules=[0])
        step, _ = request(d, mock.function, args)
        job = dict(task='case', calls_hash=digest(calls), steps=[step])
        with patch.dict(sys.modules, {'agentdojo.functions_runtime':NS(FunctionsRuntime=Runtime)}):
            replay = task_replay(suite,job,d)
            job['reference'] = replay()
            log.clear()
            self.assertEqual(replay(lambda *_:log.append('admit'), log.append),job['reference'])
            self.assertEqual(log,['admit','tool',True])
            log.clear()
            def deny(*args):
                raise PermissionError()
            with self.assertRaises(PermissionError):
                replay(deny,log.append)
            self.assertEqual(log,[])
            with patch.object(Runtime, 'run_function', side_effect=RuntimeError()):
                with self.assertRaises(RuntimeError):
                    replay(lambda *_:log.append('admit'),log.append)
            self.assertEqual(log,['admit',False])

    def test_export_from_artificial_observations(self):
        # Small synthetic subset, one branching task per suite plus a short task.
        w = deepcopy(self.work)
        selected = [next(k for k,j in w['jobs'].items() if j['F']>1 and j['suite']==s)
                    for s in SUITES]
        selected.append(next(k for k,j in w['jobs'].items() if len(j['steps'])==1))
        w['jobs'] = {k:w['jobs'][k] for k in selected}
        original = deepcopy(w)
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            for sub in ('raw','summary','metadata'):
                (base / sub).mkdir()
            for j in w['jobs'].values():
                j['reference'] = reference(j)
            (base/'metadata/e4-plan.json').write_text(json.dumps(w))
            for b in BLOCKS:
                samples = [sample('E4',b,a,None if i<2 else 128,100) for i,a in enumerate(SCHEMES)]
                (base/f'raw/E4-{b}-init.json').write_text(json.dumps(samples))
                with (base/f'raw/E4-{b}.jsonl').open('w') as stream:
                    for idx,(key,j) in enumerate(w['jobs'].items()):
                        d = w['domains'][j['suite']]
                        for part in (['A','B'] if j['F']>1 else ['A']):
                            for r in rounds(b):
                                for pos,arm in enumerate(order(part,idx,r)):
                                    a = fixture(j,d,arm,idx+1)
                                    print(json.dumps(dict(a,key=key,round=r,block=b,part=part,
                                                          position=pos)),file=stream)
            with patch('harness.analysis.e4.plan',return_value=original):
                summarize(base)
            def rows(name):
                with (base/f'summary/E4_{name}.csv').open(encoding='utf-8-sig') as f:
                    return list(csv.DictReader(f))
            self.assertEqual((len(rows('A')),len(rows('B'))),(20,5))
            self.assertEqual(float(rows('A')[-1]['proving_ms']),3.0)
            self.assertGreater(float(rows('B')[-1]['setup_saving_pct']),0)
            self.assertEqual(float(rows('B')[-1]['verify_saving_pct']),0)
            for x in rows('pairs'):
                if x['suite']=='Overall' and x['part']=='A' and x['metric']=='subsequent_ms':
                    self.assertEqual((x['n'],x['block_n']),('4','5'))
