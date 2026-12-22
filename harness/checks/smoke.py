"""Run offline smoke tests in a separate output directory."""
import argparse
import ctypes as c
import json
from pathlib import Path

from harness.checks.offline import OfflineGuard
from harness.paths import PROJECT, RUN_ID

POINTS = {
    'E1': ('center', 'N16', 'N256', 'k1', 'k16', 'F16', 'D16'),
    'E2': ('mixed_R1', 'mixed_R50', 'increasing_R50', 'decreasing_R50'),
}


def sessions(exp):
    from harness.analysis import e1, e2
    from harness.experiments import e1_run as worker

    work = (worker.e1_plan if exp == 'E1' else worker.e2_plan)()
    chosen = {k: work['conditions'][k] for k in POINTS[exp]}
    sizes = sorted({p['N'] for p in chosen.values()})
    worker.single_thread()
    with OfflineGuard():
        worker.initialize(dict(conditions=chosen, axes={'N': sizes}), 1, exp)
        for index, (key, p) in enumerate(work['conditions'].items()):
            if key not in chosen:
                continue
            steps = work['steps'] if exp == 'E1' else p['steps']
            for arm in worker.ordered_arms(p, index, 1):
                print(exp, key, arm, flush=True)
                worker.single_thread()
                row = dict(condition=key, arm=arm, **worker.trial(p, arm, steps))
                worker.single_thread()
                e1.validate(row, p, steps)
                if exp == 'E1':
                    e1.metrics(row)
                else:
                    e2.metrics(row, p)
                    e2.switch_groups(row, p)
                yield row


def ablations():
    from harness.analysis.e3 import metrics
    from harness.experiments import e3_run as w

    p = w.plan()
    edges = w.Edges(*(w.Edge(e['tools'], e['upper'], e['quota'], e['depth'])
                      for e in p['edges']))
    lib = w.library()
    with OfflineGuard():
        w.single_thread()
        elapsed = c.c_uint64()
        w.check(lib.vd_e3_init(c.byref(elapsed)), 1)
        w.check(lib.vd_e3_round(edges), 1, 1)
        for pos, mode in enumerate(w.order(1), 1):
            print('E3', mode, flush=True)
            row = w.measure(lib, p, 1, 1, pos, mode)
            metrics(row, p)
            yield row


def tasks():
    from agentdojo.task_suite.load_suites import get_suite
    from harness.analysis import e4
    from harness.experiments import e4_run as w
    from harness.experiments.e1_run import single_thread

    if w.version('agentdojo') != w.P['agentdojo_version']:
        raise ValueError('AgentDojo version drift')
    work = w.plan()
    jobs = work['jobs']
    # One maximum-fanout task per suite plus a single-branch control.
    selected = {max((j['F'], k) for k, j in jobs.items() if j['suite'] == s)[1]
                for s in work['domains']}
    selected.add(next(k for k, j in jobs.items() if j['F'] == 1))
    single_thread()
    w.initialize(work, 1)
    with w.fixed_tool_clock(work['clock']), OfflineGuard():
        suites = {s: get_suite(work['benchmark'], s) for s in work['domains']}
        for index, (key, job) in enumerate(jobs.items()):
            if key not in selected:
                continue
            s = job['suite']
            domain = work['domains'][s]
            replay = w.task_replay(suites[s], job, domain)
            job['reference'] = replay()
            for part in ('AB' if job['F'] > 1 else 'A'):
                for arm in w.order(part, index, 1):
                    print('E4-' + part, key, arm, flush=True)
                    row = dict(key=key, part=part, arm=arm, F=job['F'],
                               **w.trial(arm, part, job, domain, replay, job['reference']))
                    e4.validate(row, job, domain)
                    e4.metrics(row)
                    yield row


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('experiment', choices=[*POINTS, 'E3', 'E4', 'E5'])
    parser.add_argument('directory', type=Path)
    args = parser.parse_args()
    base = args.directory.resolve()
    if RUN_ID or base.parent != PROJECT / '.local/smoke' or not base.is_dir() or not __debug__:
        parser.error('Use reproduce.sh --smoke in a fresh diagnostic directory')
    exp = args.experiment
    if exp == 'E5':
        from harness.e5.decisions import execute
        from harness.e5.decision_results import summarize_smoke
        (base / 'metadata').mkdir()
        (base / 'raw').mkdir()
        execute(base, 'v10::client::e5::paper_smoke')
        stats = summarize_smoke(base)
    else:
        rows = sessions(exp) if exp in POINTS else ablations() if exp == 'E3' else tasks()
        stats = dict(trials=0, calls=0)
        with (base / f'{exp}.jsonl').open('x') as out:
            for row in rows:
                print(json.dumps(row, allow_nan=False), file=out, flush=True)
                stats['trials'] += 1
                stats['calls'] += len(row['calls'])
        if not stats['calls']:
            raise ValueError('empty smoke sample')
    print(exp, 'smoke PASS', stats, flush=True)


if __name__ == '__main__':
    main()
