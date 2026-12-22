"""Summarize ablation results and paired confidence intervals."""
import json
from statistics import fmean

from harness.analysis.paired import paired_stats
from harness.analysis.e1 import require, save
from harness.experiments.e3_ablation import BOTH, MODES, NO_I, NO_II, NO_SV, V, events, order, plan
from harness.paths import OUTPUT
from harness.public_init import BLOCKS, rounds

METRICS = ('setup_ms', 'proving_ms', 'verify_ms', 'comm_B_per_call')


def metrics(trial, p):
    calls = trial['calls']
    require(len(calls) == p['R'], 'E3 incomplete session')
    setup = [trial[k] for k in ('holder_ns', 'issue_delegate_ns', 'receipt_ns')]
    require(min(setup) > 0, 'E3 setup')
    for i, (c, req) in enumerate(zip(calls, p['steps']), 1):
        require(c['request'] == req, 'E3 input')
        require(events(trial['mode'], i, p).items() <= c.items(), ('E3 wire/trigger', i))
        require(min(c['prepare_ns'], c['verify_ns']) > 0 and c['ack_ns'] >= 0, 'E3 time')
    return dict(setup_ms=sum(setup) / 1e6,
                proving_ms=fmean(c['prepare_ns'] for c in calls) / 1e6,
                verify_ms=fmean(c['verify_ns'] for c in calls) / 1e6,
                comm_B_per_call=fmean(c['size'] for c in calls))


def summarize(base):
    p = plan()
    require(json.loads((base / 'metadata/e3-plan.json').read_text()) == p, 'E3 plan')
    series = {m: [] for m in MODES}
    starts = []
    for b in BLOCKS:
        lines = (base / f'raw/E3-{b}.jsonl').read_text().splitlines()
        require(len(lines) == 1 + len(rounds(b)) * len(MODES), 'E3 block size')
        init = json.loads(lines[0])
        require(init['block'] == b and init['init_ns'] > 0, 'E3 initialization')
        starts.append(init)
        data = iter(lines[1:])
        for r in rounds(b):
            for pos, m in enumerate(order(r), 1):
                a = json.loads(next(data))
                require((a['block'], a['round'], a['position'], a['mode']) == (b, r, pos, m),
                        'E3 pairing')
                series[m].append(dict(block=b, round=r, position=pos, **metrics(a, p)))
    table = [dict(variant=m, **{k: fmean(x[k] for x in series[m]) for k in METRICS})
             for m in MODES]
    pairs = [dict(left=x, right=y, metric=k, **paired_stats(series[x], series[y], k))
             for x, y in [(BOTH, V), (NO_I, V), (NO_II, V), (NO_SV, V), (NO_II, NO_SV)]
             for k in METRICS]
    save(base, 'E3', table)
    audit = dict(init=starts, rounds=series, left_minus_right=pairs)
    (base / 'summary/E3_audit.json').write_text(json.dumps(audit, indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    summarize(OUTPUT)
