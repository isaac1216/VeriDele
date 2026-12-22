"""Each parameter setting groups the schemes paired in a round."""
from harness.config import DEFAULT, load
from harness.experiments.e2_sessions import request_values

CENTER = DEFAULT['center']
CONFIG = load('e1')
E1_CALLS = CONFIG['calls']
AXES = CONFIG['axes']
SCHEMES = ['VeriDele', 'CapAgent', 'FDAAC-CR', 'DAC']
SHARED, INDEPENDENT = 'Shared Tree', 'Independent Chains'


def conditions():
    """Only identical N, k and D center trials share observations. F has its own Qmax."""
    yield 'center', dict(CENTER), SCHEMES
    for axis, values in AXES.items():
        for x in values:
            if axis != 'F' and x == CENTER.get(axis, 1):
                continue
            arms = {'F': [SHARED, INDEPENDENT], 'D': SCHEMES[:1]}.get(axis, SCHEMES)
            yield f'{axis}{x}', dict(CENTER, **{axis: x}), arms


def nodes(p, arm):
    """Preorder. IDs are one-based. Zero denotes an issuer, never a holder."""
    f, k, q, u = p.get('F', 1), p['k'], p['Q'], p['U']
    rows = []

    def edge(parent, depth, quota):
        size = (5, 6)[depth] if depth < 2 else 8 + depth - 2
        upper = u + (0 if not depth else 1600 + 2000 * (depth - 1))
        rows.append(dict(parent=parent, tools=size, upper=upper, quota=quota, depth=depth))
        return len(rows)

    independent = arm == INDEPENDENT
    for i in range(f if independent else 1):
        parent = 0
        for depth in reversed(range(1, k)):
            slack = 16 + 20 * (depth - 1)
            # Match the aggregate budget even when the slack is not divisible by F.
            quota = q + slack // f + int(i < slack % f) if independent else f * q + slack
            parent = edge(parent, depth, quota)
        for _ in range(1 if independent else f):
            edge(parent, 0, q)
    return rows


def plan():
    workloads = {}
    for key, p, arms in conditions():
        workloads[key] = dict(
            {'F': 1, 'D': 1, **p},
            Qmax=CONFIG['fork_max_quota'] if 'F' in p else CONFIG['max_quota'],
            B=CONFIG['block'], h_D=CONFIG['map_height'], R=E1_CALLS,
            arms={arm: nodes(p, arm) for arm in arms},
        )
    steps = [[i % DEFAULT['tool_cycle'], v]
             for i, v in enumerate(request_values('mixed', E1_CALLS))]
    return dict(conditions=workloads, steps=steps, blocks=DEFAULT['blocks'],
                warmups=DEFAULT['warmups'], measured=DEFAULT['measured'],
                order='round-robin leaves within each call index', axes=AXES,
                setup_points=CONFIG['setup_points'])


def ordered_arms(point, index, round_id):
    arms = list(point['arms'])
    shift = (index + round_id + 1) % len(arms)
    return arms[shift:] + arms[:shift]
