"""Summarize session lengths, parameter histories, and block transitions."""
from collections import defaultdict
from statistics import fmean

from harness.analysis.paired import block_estimate, estimate, paired_stats
from harness.analysis.e1 import read_trials, require, save
from harness.experiments.e1_params import SCHEMES
from harness.experiments.e2_sessions import E2_LENGTHS, HISTORY_LENGTH, plan
from harness.paths import OUTPUT
from harness.public_init import ROUNDS

V = SCHEMES[0]
CURVES = [(s, 'mixed', s) for s in SCHEMES[1:]] + [
    (V, history, f'{V}-{history.title()}')
    for history in ('increasing', 'mixed', 'decreasing')
]
PANELS = {'a': 'online_avg_ms', 'b': 'inclusive_avg_ms'}
PHASES = ('proving_ms', 'verify_ms', 'online_ms', 'bytes')


def group_means(calls):
    if not calls:
        return dict.fromkeys(PHASES)
    proving = fmean(c['prepare_ns'] for c in calls) / 1e6
    verify = fmean(c['verify_ns'] for c in calls) / 1e6
    return dict(proving_ms=proving, verify_ms=verify, online_ms=proving + verify,
                bytes=fmean(c['size'] for c in calls))


def metrics(a, p):
    """One complete session, including every later switch in the subsequent mean."""
    calls = a['calls']
    later = calls[1:]
    vd = a['arm'] == V
    setup = (a['separate_keygen_ns'] + sum(h['native_ns'] for h in a['hops'])) / 1e6
    total = sum(c['prepare_ns'] + c['verify_ns'] for c in calls) / 1e6
    within = [c for c in later if not c['switch']] if vd else []
    switches = [c for c in later if c['switch']] if vd else []
    proofs = sum(c['mask'] for c in calls) if vd else None
    r = p['R']
    require(len(calls) == r, 'session length')
    if vd:
        expected = {'increasing': r, 'decreasing': 1, 'mixed': (r + 1) // 2}
        require(proofs == expected[p['history']], 'proof count')
        require(len(switches) == (r - 1) // p['B'], 'later switch count')
    out = dict(setup_ms=setup, online_total_ms=total, inclusive_total_ms=total + setup,
               online_avg_ms=total / r, inclusive_avg_ms=(total + setup) / r,
               total_bytes=sum(c['size'] for c in calls), first_count=1,
               subsequent_count=r - 1, within_count=len(within) if vd else None,
               switch_count=len(switches) if vd else None, proof_count=proofs,
               reuse_pct=100 * (r - proofs) / r if vd else None)
    for name, group in [('first', calls[:1]), ('subsequent', later), ('within', within),
                        ('switch', switches), ('avg', calls)]:
        for metric, value in group_means(group).items():
            if name != 'avg' or metric != 'online_ms':
                out[f'{name}_{metric}'] = value
    return out


def switch_groups(a, p):
    """Separate refresh and reuse. Exclude the first opening of each tool."""
    if a['arm'] != V or p['R'] != HISTORY_LENGTH or p['history'] == 'mixed':
        return {}
    mask = int(p['history'] == 'increasing')
    seen = set()
    groups = {'within': [], 'switch': []}
    for c in a['calls']:
        if c['tool'] in seen:
            require(c['mask'] == mask, 'confounded switch comparison')
            groups['switch' if c['switch'] else 'within'].append(c)
        seen.add(c['tool'])
    require([len(g) for g in groups.values()] == [39, 6], 'switch table counts')
    return {event: dict(calls_per_round=len(group), **group_means(group))
            for event, group in groups.items()}


def interval(rows, metric):
    values = [row[metric] for row in rows]
    require(len(values) == ROUNDS and None not in values, ('incomplete series', metric))
    stats = estimate(values)
    return dict(n=stats['n'], mean=stats['delta'], ci_low=stats['low'], ci_high=stats['high'],
                **block_estimate(values))


def session_curves(series):
    return [dict(panel=panel, axis='R', x=r, curve=label, scheme=scheme, history=history,
                 metric=metric, unit='ms', **interval(series[history, r, scheme], metric))
            for panel, metric in PANELS.items()
            for scheme, history, label in CURVES for r in E2_LENGTHS]


def means(rows):
    require(len(rows) == ROUNDS, 'incomplete session rounds')
    out = {}
    for key in rows[0]:
        vals = [row[key] for row in rows]
        if all(v is None for v in vals):
            out[key] = None
        else:
            require(None not in vals, ('missing value', key))
            out[key] = fmean(vals)
    return out


def switch_tables(groups):
    table, differences = [], []
    for mask, history in enumerate(('decreasing', 'increasing')):
        labels = dict(history=history, R=HISTORY_LENGTH, mask=mask)
        for event in ('within', 'switch'):
            rows = groups[history, event]
            table.append(dict(**labels, event=event, rounds=ROUNDS, **means(rows)))
        for metric in PHASES:
            # Pair within the same measured session before estimating uncertainty.
            diff = paired_stats(groups[history, 'switch'], groups[history, 'within'], metric)
            if metric == 'bytes':
                require(diff['delta'] == 970, 'unexpected switch payload increment')
            differences.append(dict(**labels, contrast='switch-minus-within', metric=metric, **diff))
    return table, differences


def summarize(base):
    work = plan()
    starts, trials, summary, pairs = [], [], [], []
    series, groups = defaultdict(list), defaultdict(list)
    for a, p in read_trials(base, 'E2', work, starts):
        history, r, scheme = p['history'], p['R'], a['arm']
        values = metrics(a, p)
        series[history, r, scheme].append(values)
        trials.append(dict(history=history, R=r, scheme=scheme, block=a['block'],
                           round=a['round'], position=a['position'], **values))
        for event, result in switch_groups(a, p).items():
            groups[history, event].append(result)
    for p in work['conditions'].values():
        history, r = p['history'], p['R']
        reference = series[history, r, V]
        for scheme in SCHEMES:
            rows = series[history, r, scheme]
            summary.append(dict(history=history, R=r, scheme=scheme, rounds=ROUNDS, **means(rows)))
            if scheme != V:
                for metric in ('setup_ms', 'first_online_ms', 'subsequent_online_ms',
                               'online_avg_ms', 'inclusive_avg_ms', 'avg_bytes'):
                    if rows[0][metric] is not None:
                        pairs.append(dict(history=history, R=r, reference=V, comparator=scheme,
                                          metric=metric, **paired_stats(reference, rows, metric)))
    history_fields = ('history', 'R', 'scheme', 'first_proving_ms', 'subsequent_proving_ms',
                      'avg_proving_ms', 'first_verify_ms', 'subsequent_verify_ms',
                      'avg_verify_ms', 'avg_bytes', 'proof_count', 'reuse_pct')
    histories = [{k: row[k] for k in history_fields} for row in summary if row['R'] == HISTORY_LENGTH]
    switch, differences = switch_tables(groups)
    for name, data in [('E2_sessions', session_curves(series)), ('E2_history', histories),
                       ('E2_switch', switch), ('E2_switch_pairs', differences),
                       ('E2_init', starts), ('E2_rounds', trials), ('E2', summary), ('E2_pairs', pairs)]:
        save(base, name, data)


if __name__ == '__main__':
    summarize(OUTPUT)
