"""Replay AgentDojo tasks sequentially for E4."""
from collections import Counter
import copy
import ctypes as c
from importlib.metadata import version
import json
import sys
import time
from types import SimpleNamespace

from harness.checks.offline import OfflineGuard
from harness.common import digest, native
from harness.experiments.e4_plan import P, SCHEMES, V, order, plan, request
from harness.paths import OUTPUT
from harness.public_init import BLOCKS, rounds, timed
from harness.workloads.tool_clock import fixed_tool_clock

Edge, Stats = c.c_uint64 * 4, c.c_uint64 * 7


def bindings(lib):
    for name, args in {
        'init': [], 'catalog': [c.c_char_p, c.c_size_t, c.c_char_p, c.c_char_p],
        'open': [c.c_char_p],
        'edge': [c.c_size_t, c.c_char_p, c.c_uint32, c.c_uint32, c.c_uint8, c.POINTER(Edge)],
        'call': [c.c_size_t, c.c_char_p, c.c_size_t, c.POINTER(Stats)],
        'finish': [c.c_uint8, c.POINTER(c.c_uint64)],
    }.items():
        fn = getattr(lib, 'vd_e4_' + name)
        fn.argtypes, fn.restype = args, c.c_int


def checked(status):
    if status:
        raise RuntimeError(('E4 VeriDele', status))


def initialize(work, block):
    from harness.experiments.e1_run import VD, prepare_issuer, parameters
    bindings(VD)

    def publish():
        checked(VD.vd_e4_init())
        for d in work['domains'].values():
            checked(VD.vd_e4_catalog(bytes.fromhex(d['domain']), len(d['units']),
                                     bytes(d['rules']), bytes(d['used'])))
        return 0

    samples = [timed('E4', block, V, None, publish),
               timed('E4', block, SCHEMES[1], None, prepare_issuer)]
    for arm in SCHEMES[2:]:
        def prepare():
            parameters(arm, P['N'])
            return 0
        samples.append(timed('E4', block, arm, P['N'], prepare))
    return samples


def task_replay(suite, job, domain):
    from agentdojo.functions_runtime import FunctionsRuntime

    task = suite.user_tasks[job['task']]
    pre = task.init_environment(suite.load_and_inject_default_environment({}))
    truth = task.ground_truth(pre.model_copy(deep=True))
    if digest(truth) != job['calls_hash']:
        raise ValueError(('ground_truth drift', job['task']))
    functions = {f.name: f for f in suite.tools}
    if sorted(functions) != domain['tools']:
        raise ValueError('AgentDojo catalog drift')

    def replay(before=None, after=None):
        results, requests = [], []

        class Observe(FunctionsRuntime):
            def run_function(self, env, function, kwargs, raise_on_error=False):
                i = len(requests)
                step = job['steps'][i]
                args = functions[function].parameters.model_validate(kwargs).model_dump(mode='json')
                info, body = request(domain, function, args)
                if any(step[k] != info[k] for k in ('tool', 'id', 'role', 'values')):
                    raise ValueError(('mapping drift', job['task'], i))
                requests.append(info['request_sha256'])
                if before:
                    if requests[-1] != job['reference']['requests'][i]:
                        raise ValueError(('normalized arguments changed', job['task'], i))
                    before(i, body)
                try:
                    value, error = super().run_function(env, function, kwargs, raise_on_error=True)
                    if error is not None:
                        raise RuntimeError(('AgentDojo error', job['task'], i))
                except Exception:
                    if after:
                        after(False)
                    raise
                if after:
                    after(True)
                results.append(digest(native(value)))
                return value, error

        env = pre.model_copy(deep=True)
        runtime = Observe(suite.tools)
        calls = copy.deepcopy(truth)
        for call in calls:
            runtime.run_function(env, call.function, copy.deepcopy(call.args), True)
        if len(results) != len(job['steps']):
            raise ValueError('AgentDojo expansion drift')
        state = digest(env)
        utility = suite._check_user_task_utility(
            task, [{'type': 'text', 'content': task.GROUND_TRUTH_OUTPUT}], pre, env, calls)
        return dict(requests=requests, outputs=results, state=state, utility=bool(utility))
    return replay


def build_tree(lib, domain, edges):
    checked(lib.vd_e4_open(bytes.fromhex(domain['domain'])))
    hops = []
    for node, edge in enumerate(edges, 1):
        stats = Edge()
        bitmap = bytes(i in edge['tools'] for i in range(P['N']))
        checked(lib.vd_e4_edge(edge['parent'], bitmap, edge['upper'], edge['quota'],
                              edge['depth'], stats))
        hops.append(dict(node=node, keygen_ns=stats[0], issue_ns=stats[1], receive_ns=stats[2],
                         native_ns=sum(stats[:3]), handoff_bytes=stats[3]))
    return hops


def trial(arm, part, job, domain, replay, reference):
    from harness.experiments.e1_run import (VD, CapAgentBackend, PairingBackend,
                                            Replay, invoke, single_thread)
    single_thread()
    tree = job['arms']['A' if part == 'A' else arm]
    edges = tree['edges']
    backend = registry = None
    keygen = 0
    calls, seq = [], Counter()

    def before(i, body):
        started = time.time_ns()
        node = tree['route'][i]
        seq[node] += 1
        r = seq[node]
        if backend is None:
            stats = Stats()
            checked(VD.vd_e4_call(node, body, len(body), stats))
            if stats[6] != r:
                raise ValueError('leaf sequence drift')
            obs = dict(prepare_ns=stats[0], verify_ns=stats[1], size=stats[2],
                       cached_hops=stats[3], mask=stats[4], switch=stats[5])
        else:
            obs = invoke(node, backend, body, r)
            if registry is not None and len(registry) != i+1:
                raise ValueError('CapAgent UID registry drift')
        calls.append(dict(seq=i+1, node=node, r=r, started_unix_ns=started,
                          accepted=True, confirmed=None, **obs))

    def after(ok):
        if backend is None:
            elapsed = c.c_uint64()
            checked(VD.vd_e4_finish(int(ok), c.byref(elapsed)))
            calls[-1]['confirm_ns'] = elapsed.value
            calls[-1]['confirmed'] = ok

    try:
        if arm in SCHEMES[1:]:
            sets = [x['tools'] for x in edges]
            schema = SimpleNamespace(n=P['N'], k=P['k'], policy_sets=sets)
            if arm == SCHEMES[1]:
                registry = Replay()
                backend = CapAgentBackend(schema, registry)
            else:
                backend = PairingBackend(arm, schema)
                keygen = backend.keygen_ns
            hops = backend.setup
        else:
            hops = build_tree(VD, domain, edges)
        observed = replay(before, after)
        if observed != reference:
            raise ValueError(('business mismatch', job['task'], arm))
        single_thread()
        return dict(hops=hops, separate_keygen_ns=keygen, calls=calls, business=observed)
    finally:
        if backend is not None:
            backend.close()
        if registry is not None:
            registry.close()


def run(block):
    from agentdojo.task_suite.load_suites import get_suite
    from harness.analysis.e4 import validate
    from harness.experiments.e1_run import single_thread
    if block not in BLOCKS or version('agentdojo') != P['agentdojo_version']:
        raise ValueError('E4 block/version')
    work = plan()
    single_thread()
    starts = initialize(work, block)
    with (OUTPUT / f'raw/E4-{block}-init.json').open('x') as out:
        json.dump(starts, out)
    frozen = OUTPUT / 'metadata/e4-plan.json'
    with fixed_tool_clock(work['clock']), OfflineGuard():
        suites = {s: get_suite(work['benchmark'], s) for s in work['domains']}
        for s, suite in suites.items():
            ids = {j['task'] for j in work['jobs'].values() if j['suite'] == s}
            if set(suite.user_tasks) != ids:
                raise ValueError(('task inventory drift', s))
        replays = {}
        for key, job in work['jobs'].items():
            s = job['suite']
            replay = task_replay(suites[s], job, work['domains'][s])
            replays[key] = replay
            job['reference'] = replay()
        if block == 1:
            with frozen.open('x') as out:
                json.dump(work, out, indent=2)
        if json.loads(frozen.read_text()) != work:
            raise ValueError('E4 reference drift')
        with (OUTPUT / f'raw/E4-{block}.jsonl').open('x') as out:
            for index, (key, job) in enumerate(work['jobs'].items()):
                d = work['domains'][job['suite']]
                for part in (['A', 'B'] if job['F'] > 1 else ['A']):
                    print('E4-' + part, block, key, flush=True)
                    for r in (*work['warmups'], *rounds(block)):
                        for pos, arm in enumerate(order(part, index, r)):
                            try:
                                row = trial(arm, part, job, d, replays[key], job['reference'])
                            except Exception as exc:
                                raise RuntimeError(('E4 stopped', key, part, block, r, arm)) from exc
                            a = dict(key=key, part=part, block=block, round=r, position=pos, arm=arm,
                                     **row)
                            validate(a, job, d)
                            if r > 0:
                                print(json.dumps(a, separators=(',', ':')), file=out, flush=True)


if __name__ == '__main__':
    run(int(sys.argv[1]))
