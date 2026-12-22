"""Validate E1 traces and summarize benchmark results."""
import csv
import hashlib
import json
from statistics import fmean
import struct

from harness.experiments.e1_params import (
    AXES, CENTER, INDEPENDENT, SCHEMES, SHARED, ordered_arms, plan,
)
from harness.paths import OUTPUT
from harness.public_init import BLOCKS, ROUNDS, check, rounds

V = SCHEMES[0]


def require(ok, detail):
    if not ok:
        raise ValueError(('invalid performance observation', detail))


def expected_size(p, first, new_tool, switch, mask):
    k = p['k']
    ht = (p['N'] - 1).bit_length()
    hq = ((p['Qmax'] - 1) // p['B']).bit_length()
    path = 48 + k * (101 + 64 + 96 + 34 + 32 * p['h_D']) + (k - 1) * 608
    return ((73 + path if first else 106) + k * (34 + 32 * hq if switch else 32)
            + (32 * k * (1 + ht) if new_tool else 0) + (1216 if mask else 0))


def validate(a, p, steps):
    arm = a['arm']
    tree = arm in (V, SHARED, INDEPENDENT)
    edges = p['arms'][arm]
    leaves = [i for i, e in enumerate(edges, 1) if not e['depth']]
    require(len(leaves) == p['F'] and len(a['hops']) == len(edges), 'topology')
    require(len(a['calls']) == p['F'] * p['R'] and len(steps) == p['R'], 'call count')
    for i, hop in enumerate(a['hops'], 1):
        require(hop['native_ns'] > 0, 'empty setup')
        if tree:
            require(hop['node'] == i and hop['handoff_bytes'] > 0, 'edge')
            require(hop['native_ns'] == hop['keygen_ns'] + hop['issue_ns'] + hop['receive_ns'],
                    'setup components')
        else:
            require(hop['hop'] == i, 'baseline hop')
    if arm in SCHEMES[2:]:
        require(a['separate_keygen_ns'] > 0, 'missing holder keys')
    else:
        require(a['separate_keygen_ns'] == 0, 'duplicate keygen')
    highest, opened = 0, set()
    for r, (tool, value) in enumerate(steps, 1):
        mask, switch = int(value > highest), int((r - 1) % p['B'] == 0)
        digest = hashlib.sha256(struct.pack('<II', tool, value)).hexdigest()
        for leaf, node in enumerate(leaves, 1):
            seq = (r - 1) * p['F'] + leaf
            c = a['calls'][seq - 1]
            require((c['seq'], c['leaf'], c['node'], c['r'], c['tool'], c['value'],
                     c['request_sha256']) == (seq, leaf, node, r, tool, value, digest), 'request')
            require(min(c['prepare_ns'], c['verify_ns'], c['size']) > 0, 'clock or bytes')
            if arm == 'CapAgent':
                require(0 < c['cap_core_verify_ns'] and 0 < c['cap_register_ns'] and
                        c['cap_core_verify_ns'] + c['cap_register_ns'] <= c['verify_ns'],
                        'CapAgent verification components')
            elif arm == 'FDAAC-CR':
                require(0 < (c['revocation_verify_ns'] or 0) <= c['verify_ns'],
                        'FDAAC-CR accumulator check')
            if tree:
                hits = p['k'] - 1 if arm == SHARED and leaf > 1 and r == 1 else 0
                size = expected_size(p, r == 1, tool not in opened, switch, mask)
                require((c['cached_hops'], c['mask'], c['switch'], c['size']) ==
                        (hits, mask, switch, size), (a['condition'], arm, leaf, r, 'wire/cache'))
        highest = max(highest, value)
        opened.add(tool)


def metrics(a):
    calls = a['calls']
    first = [c for c in calls if c['r'] == 1]
    later = [c for c in calls if c['r'] > 1]
    tree = a['arm'] in (V, SHARED, INDEPENDENT)
    setup = (a['separate_keygen_ns'] + sum(e['native_ns'] for e in a['hops'])) / 1e6
    online = fmean(c['prepare_ns'] + c['verify_ns'] for c in calls) / 1e6
    out = dict(setup_ms=setup, setup_per_leaf_ms=setup / len(first), online_avg_ms=online,
               inclusive_avg_ms=online + setup / len(calls),
               comm_bytes_per_call=fmean(c['size'] for c in calls),
               cached_hops=sum(c['cached_hops'] for c in first) if tree else None,
               handoff_bytes=sum(h['handoff_bytes'] for h in a['hops']) if tree else None)
    # validate() enforces leaf order within each call index. Only the first
    # leaf sees a cold prefix in the shared tree.
    for phase, field in [('proving', 'prepare_ns'), ('verify', 'verify_ns')]:
        out[f'{phase}_avg_ms'] = fmean(c[field] for c in calls) / 1e6
        out[f'first_leaf_{phase}_ms'] = first[0][field] / 1e6
        out[f'sibling_first_{phase}_ms'] = (
            fmean(c[field] for c in first[1:]) / 1e6 if len(first) > 1 else None)
        out[f'first_{phase}_ms'] = fmean(c[field] for c in first) / 1e6
        out[f'subsequent_{phase}_ms'] = fmean(c[field] for c in later) / 1e6
    for name, group in [('first', first), ('subsequent', later)]:
        out[name + '_bytes'] = fmean(c['size'] for c in group)
    return out


def condition_key(axis, x):
    # F=1 has a different quota tree height, so it is never the center.
    return 'center' if x == CENTER.get(axis, 1 if axis == 'D' else None) else f'{axis}{x}'


def panels():
    """Use the same parameter sweeps for proving and verification."""
    for letters, phase in [('abcd', 'proving'), ('efgh', 'verify')]:
        for panel, axis in zip(letters, 'NkFD'):
            for x in AXES[axis]:
                key = condition_key(axis, x)
                if axis in ('N', 'k'):
                    for arm in SCHEMES:
                        yield panel, axis, x, key, arm, arm, f'{phase}_avg_ms'
                elif axis == 'F':
                    yield panel, axis, x, key, SHARED, 'First Leaf', f'first_leaf_{phase}_ms'
                    if x > 1:
                        yield panel, axis, x, key, SHARED, 'Sibling Leaves', f'sibling_first_{phase}_ms'
                    yield panel, axis, x, key, SHARED, 'Subsequent', f'subsequent_{phase}_ms'
                else:
                    yield panel, axis, x, key, V, 'First', f'first_{phase}_ms'
                    yield panel, axis, x, key, V, 'Subsequent', f'subsequent_{phase}_ms'
                    yield panel, axis, x, key, V, 'Average', f'{phase}_avg_ms'


def setup_table(work, lookup):
    """Selected views of the same rounds, without pooling repeated center rows."""
    for axis, values in work['setup_points'].items():
        for x in values:
            key = condition_key(axis, x)
            arms = [V] if axis == 'D' else work['conditions'][key]['arms']
            for arm in arms:
                setup = lookup[key, arm, 'setup_ms']
                handoff = (lookup[key, arm, 'handoff_bytes']['mean'] / 1000
                           if arm in (V, SHARED, INDEPENDENT) else None)
                yield dict(axis=axis, x=x, condition=key, arm=arm, n=setup['n'],
                           setup_ms=setup['mean'], setup_ci_low_ms=setup['ci_low'],
                           setup_ci_high_ms=setup['ci_high'], handoff_kb=handoff,
                           comm_bytes_per_call=lookup[key, arm, 'comm_bytes_per_call']['mean'])


def save(base, name, rows):
    with (base / 'summary' / (name + '.csv')).open('w', newline='', encoding='utf-8-sig') as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def read_trials(base, exp, work, init_rows):
    """Check the complete ordered trace against a fresh plan before exporting any CSV."""
    require(json.loads((base / f'metadata/{exp.lower()}-plan.json').read_text()) == work, 'plan')
    points = work['conditions']
    expected = [(s, None) for s in SCHEMES[:2]] + [
        (s, n) for s in SCHEMES[2:] for n in work['axes']['N']]
    for block in BLOCKS:
        starts = json.loads((base / f'raw/{exp}-{block}-init.json').read_text())
        check(starts, exp, block, expected)
        init_rows.extend(starts)
        with (base / f'raw/{exp}-{block}.jsonl').open() as stream:
            for index, (key, p) in enumerate(points.items()):
                for r in rounds(block):
                    for pos, arm in enumerate(ordered_arms(p, index, r)):
                        line = stream.readline()
                        require(bool(line), (key, arm, block, r, 'missing trial'))
                        a = json.loads(line)
                        require((a['condition'], a['arm'], a['block'], a['round'], a['position'])
                                == (key, arm, block, r, pos), 'missing, extra or unpaired trial')
                        validate(a, p, p['steps'] if exp == 'E2' else work['steps'])
                        yield a, p
            require(not stream.read().strip(), 'extra data')


def summarize(base):
    from harness.analysis.paired import estimate, block_estimate, paired_stats
    work = plan()
    points = work['conditions']
    trials, init_rows = [], []
    series = {(key, arm): [] for key, p in points.items() for arm in p['arms']}
    for a, p in read_trials(base, 'E1', work, init_rows):
        key, arm = a['condition'], a['arm']
        values = metrics(a)
        series[key, arm].append(values)
        trials.append(dict(condition=key, arm=arm, block=a['block'], round=a['round'],
                           **{k: v for k, v in p.items() if k != 'arms'}, **values))
    summaries, pairs, parameter_rows = [], [], []
    lookup = {}
    for (key, arm), rows in series.items():
        require(len(rows) == ROUNDS, 'incomplete series')
        ref = next(iter(points[key]['arms']))
        for metric in rows[0]:
            values = [row[metric] for row in rows]
            if all(v is None for v in values):
                continue
            result = estimate(values)
            stats = dict(n=result['n'], mean=result['delta'], ci_low=result['low'],
                         ci_high=result['high'], **block_estimate(values))
            lookup[key, arm, metric] = stats
            summaries.append(dict(condition=key, arm=arm, metric=metric, **stats))
            if arm != ref:
                pairs.append(dict(condition=key, reference=ref, comparator=arm, metric=metric,
                                  **paired_stats(series[key, ref], rows, metric)))
    for panel, axis, x, key, arm, label, metric in panels():
        parameter_rows.append(dict(
            panel=panel, axis=axis, x=x, curve=label, metric=metric, unit='ms',
            condition=key, arm=arm, **lookup[key, arm, metric]))
    setup = list(setup_table(work, lookup))
    save(base, 'E1_init', init_rows)
    save(base, 'E1_rounds', trials)
    save(base, 'E1', summaries)
    save(base, 'E1_pairs', pairs)
    save(base, 'E1_parameters', parameter_rows)
    save(base, 'E1_setup', setup)


if __name__ == '__main__':
    summarize(OUTPUT)
