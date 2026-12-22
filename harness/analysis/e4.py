"""Aggregate E4 task replay results."""
from collections import Counter, defaultdict
import json
from statistics import fmean

from harness.analysis.paired import paired_stats
from harness.analysis.e1 import require, save
from harness.experiments.e4_plan import (INDEPENDENT, P, SCHEMES, SHARED, SUITES, V,
                                         order, plan)
from harness.paths import OUTPUT
from harness.public_init import BLOCKS, ROUNDS, check, rounds

METRICS = ('setup_ms', 'proving_ms', 'verify_ms', 'online_ms', 'inclusive_ms', 'comm_B')
DETAIL = ('first_ms', 'subsequent_ms', 'sibling_first_ms', 'within_ms', 'switch_ms')
B_METRICS = ('setup_ms', 'verify_ms', 'inclusive_ms')


def expected(job, domain, arm):
    tree = job['arms']['A' if arm in SCHEMES else arm]
    l = len(domain['units'])
    count, opened, high = Counter(), defaultdict(set), defaultdict(lambda: [0]*l)
    k = P['k']
    path = 48 + k*(101+64+64+32*l+34+32*P['h_D']) + (k-1)*(608+64*(l-1).bit_length())
    for i, (step, node) in enumerate(zip(job['steps'], tree['route']), 1):
        count[node] += 1
        r = count[node]
        first = r == 1
        switch = (r-1) % P['B'] == 0
        tool, v = step['id'], step['values']
        fresh = tool not in opened[node]
        mask = sum(1 << j for j, x in enumerate(v) if x > high[node][j])
        hits = k-1 if first and i > 1 and arm == SHARED else 0
        quota = k * (34+32*((P['Qmax']-1)//P['B']).bit_length() if switch else 32)
        openings = k * 32 * (1 + (P['N']-1).bit_length()) if fresh else 0
        proof = 192 + 1024*mask.bit_count() if mask else 0
        size = (path+73 if first else 106) + quota + openings + proof
        yield dict(seq=i, node=node, r=r, mask=mask, switch=int(switch), cached_hops=hits,
                   size=size, new_tool=fresh, zero=not any(v))
        opened[node].add(tool)
        high[node] = list(map(max, high[node], v))


def validate(a, job, domain):
    arm = a['arm']
    vd = arm in (V, SHARED, INDEPENDENT)
    require(a['business'] == job['reference'], 'E4 task result')
    tree = job['arms']['A' if arm in SCHEMES else arm]
    require(len(a['calls']) == len(tree['route']) == len(job['steps']), 'E4 calls')
    require(len(a['hops']) == len(tree['edges']), 'E4 edges')
    for node, h in enumerate(a['hops'], 1):
        require(h['native_ns'] > 0 and h['node' if vd else 'hop'] == node, 'E4 setup')
        if vd:
            require(h['native_ns'] == h['keygen_ns'] + h['issue_ns'] + h['receive_ns']
                    and h['handoff_bytes'] > 0, 'E4 setup components')
    keys = a['separate_keygen_ns']
    require(keys > 0 if arm in SCHEMES[2:] else keys == 0, 'E4 holder keys')
    for c, e in zip(a['calls'], expected(job, domain, arm)):
        require(c['accepted'] is True and c['started_unix_ns'] > 0, 'E4 admission')
        require(c['confirmed'] is (True if vd else None), 'E4 acknowledgement')
        fields = ['seq', 'node', 'r']
        if vd:
            fields += ['mask', 'switch', 'cached_hops', 'size']
            require(c['confirm_ns'] >= 0, 'E4 missing confirmation')
        require(all(c[x] == e[x] for x in fields), ('E4 event', arm, e['seq']))
        require(min(c['prepare_ns'], c['verify_ns'], c['size']) > 0, 'E4 clock/length')
        if arm == 'FDAAC-CR':
            require(0 < (c['revocation_verify_ns'] or 0) <= c['verify_ns'], 'E4 accumulator')
        if arm == 'CapAgent':
            require(min(c['cap_core_verify_ns'], c['cap_register_ns']) > 0 and
                    c['cap_core_verify_ns']+c['cap_register_ns'] <= c['verify_ns'], 'E4 UID')


def metrics(a):
    calls = a['calls']
    setup = (a['separate_keygen_ns'] + sum(h['native_ns'] for h in a['hops'])) / 1e6
    prove = fmean(c['prepare_ns'] for c in calls) / 1e6
    verify = fmean(c['verify_ns'] for c in calls) / 1e6

    def online(group):
        values = [c['prepare_ns'] + c['verify_ns'] for c in group]
        return fmean(values)/1e6 if values else None

    first = [c for c in calls if c['r'] == 1]
    later = [c for c in calls if c['r'] > 1]
    return dict(setup_ms=setup, proving_ms=prove, verify_ms=verify, online_ms=prove+verify,
                inclusive_ms=prove+verify+setup/len(calls), comm_B=fmean(c['size'] for c in calls),
                first_ms=online(first), subsequent_ms=online(later), sibling_first_ms=online(first[1:]),
                within_ms=online(c for c in later if c.get('switch') == 0),
                switch_ms=online(c for c in later if c.get('switch') == 1))


def counts(job, d, arm):
    ev = list(expected(job, d, arm))
    first = [x for x in ev if x['r'] == 1]
    later = [x for x in ev if x['r'] > 1]
    return dict(calls=len(ev), leaves=len(first), subsequent=len(later),
                zero_first=sum(x['zero'] for x in first), zero_later=sum(x['zero'] for x in later),
                proofs=sum(bool(x['mask']) for x in ev),
                positive_reuse=sum(not x['mask'] and not x['zero'] for x in later),
                tool_reuse=sum(not x['new_tool'] for x in later),
                switches=sum(x['switch'] for x in later), cached_hops=sum(x['cached_hops'] for x in ev))


def read_trials(base, work, starts):
    frozen = json.loads((base / 'metadata/e4-plan.json').read_text())
    for key, job in work['jobs'].items():
        ref = frozen['jobs'][key]['reference']
        require(isinstance(ref['utility'], bool) and
                len(ref['requests']) == len(ref['outputs']) == len(job['steps']), 'E4 reference')
        require(all(len(h) == 64 for h in [ref['state'], *ref['requests'], *ref['outputs']]),
                'E4 digest')
        job['reference'] = ref
    require(frozen == work, 'E4 plan drift')
    groups = [(s, None if i < 2 else P['N']) for i, s in enumerate(SCHEMES)]
    for b in BLOCKS:
        init = json.loads((base / f'raw/E4-{b}-init.json').read_text())
        check(init, 'E4', b, groups)
        starts.extend(init)
        with (base / f'raw/E4-{b}.jsonl').open() as f:
            for index, (key, job) in enumerate(work['jobs'].items()):
                d = work['domains'][job['suite']]
                for part in (['A', 'B'] if job['F'] > 1 else ['A']):
                    for r in rounds(b):
                        for pos, arm in enumerate(order(part, index, r)):
                            line = f.readline()
                            require(bool(line), 'E4 incomplete trace')
                            a = json.loads(line)
                            require((a['block'], a['key'], a['part'], a['round'], a['position'], a['arm'])
                                    == (b, key, part, r, pos, arm), 'E4 order')
                            validate(a, job, d)
                            yield key, arm, metrics(a)
            require(not f.read(), 'E4 excess rows')


def summarize(base):
    work = plan()
    starts, tasks, pairs, table_a, table_b, events, weighted = [], [], [], [], [], [], []
    series = defaultdict(list)
    for key, arm, values in read_trials(base, work, starts):
        series[key, arm].append(values)
    means = {}
    for (key, arm), rows in series.items():
        require(len(rows) == ROUNDS, 'E4 repetitions')
        job = work['jobs'][key]
        d = work['domains'][job['suite']]
        values = {k: fmean(x[k] for x in rows) if rows[0][k] is not None else None
                  for k in METRICS + DETAIL}
        means[key, arm] = values
        tasks.append(dict(task=key, arm=arm, calls=len(job['steps']), **values))

    for suite in (*SUITES, 'Overall'):
        for part in ('A', 'B'):
            keys = [k for k, j in work['jobs'].items() if (suite == 'Overall' or j['suite'] == suite)
                    and (part == 'A' or j['F'] > 1)]
            arms = SCHEMES if part == 'A' else [SHARED, INDEPENDENT]
            group = {}
            total = sum(len(work['jobs'][k]['steps']) for k in keys)
            for arm in arms:
                group[arm] = {m: fmean(means[k, arm][m] for k in keys) for m in METRICS}
                weighted.append(dict(suite=suite, arm=arm, calls=total, **{
                    m: sum(means[k, arm][m]*len(work['jobs'][k]['steps']) for k in keys)/total
                    for m in METRICS[1:]}))
                if part == 'A':
                    table_a.append(dict(suite=suite, scheme=arm, **group[arm]))
                if arm in (V, SHARED, INDEPENDENT):
                    cnt = Counter()
                    for k in keys:
                        j = work['jobs'][k]
                        cnt.update(counts(j, work['domains'][j['suite']], arm))
                    positive = cnt['subsequent'] - cnt['zero_later']
                    events.append(dict(suite=suite, arm=arm, tasks=len(keys), **cnt,
                        proof_pct=100*cnt['proofs']/total,
                        positive_reuse_pct=100*cnt['positive_reuse']/positive if positive else None,
                        tool_reuse_pct=100*cnt['tool_reuse']/cnt['subsequent'] if cnt['subsequent'] else None,
                        prefix_hit_pct=100*cnt['cached_hops']/((P['k']-1)*(cnt['leaves']-len(keys)))
                        if cnt['leaves']>len(keys) else None))
            if part == 'B':
                table_b.append(dict(suite=suite, tasks=len(keys),
                    avg_F=fmean(work['jobs'][k]['F'] for k in keys),
                    **{m.removesuffix('_ms')+'_saving_pct':
                       100*(1-group[SHARED][m]/group[INDEPENDENT][m]) for m in B_METRICS}))
            for other in arms[1:]:
                for m in METRICS + ('first_ms', 'subsequent_ms', 'sibling_first_ms'):
                    if not any(means[k, arms[0]][m] is not None for k in keys):
                        continue
                    pairs.append(dict(suite=suite, part=part, left=arms[0], right=other, metric=m,
                        **paired_stats([series[k, arms[0]] for k in keys],
                                       [series[k, other] for k in keys], m, by_task=True)))
    for name, rows in [('A', table_a), ('B', table_b), ('tasks', tasks), ('pairs', pairs),
                       ('events', events), ('weighted', weighted), ('init', starts)]:
        save(base, 'E4_' + name, rows)


if __name__ == '__main__':
    summarize(OUTPUT)
