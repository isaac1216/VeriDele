"""Paper E3. One fixed four-dimensional workload, five paired variants."""
from harness.config import DEFAULT, load
from harness.experiments.e1_params import CENTER, nodes
from harness.experiments.e2_sessions import request_values

PARAMS = load('e3')
MODES = PARAMS['modes']
BOTH, NO_I, NO_II, NO_SV, V = MODES
FULL_CHECK = {BOTH, NO_II}
UNIFORM = {BOTH, NO_I}
BP = FULL_CHECK | {NO_SV}


def plan():
    l = PARAMS['dimensions']
    steps = [[i % DEFAULT['tool_cycle']] + [x] * l for i, x in
             enumerate(request_values(PARAMS['history'], PARAMS['calls']))]
    return dict(**CENTER, F=1, D=1, L=l, B=PARAMS['block'], Qmax=PARAMS['max_quota'],
                h_D=PARAMS['map_height'], R=len(steps), history=PARAMS['history'],
                modes=MODES, edges=nodes(CENTER, V), steps=steps, blocks=DEFAULT['blocks'],
                warmups=DEFAULT['warmups'], measured=DEFAULT['measured'])


def order(r):
    shift = (r - 1) % len(MODES)
    arms = MODES[shift:] + MODES[:shift]
    return arms[::-1] if r > len(MODES) else arms


def events(mode, i, p):
    """Independent framing and trigger oracle for call i (one-based)."""
    first = i == 1
    full, uniform = mode in FULL_CHECK, mode in UNIFORM
    refresh = full or i % 2 == 1
    opened = full or i <= DEFAULT['tool_cycle']
    switch = not uniform and (i - 1) % p['B'] == 0
    k, n, l = p['k'], p['N'], p['L']
    bp = 608 + 64 * (l - 1).bit_length()
    path = 48 + k * (101 + 64 + 64 + 32 * l + 34 + 32 * p['h_D']) + (k - 1) * bp
    if uniform:
        path += k * (32 * (n - 1) + 992) + (k - 1) * (928 + 608)
    header = (73 if first else 74) + (path if first or full else 32)
    quota = 608 if uniform else k * (34 + 32 * ((p['Qmax'] - 1) // p['B']).bit_length()
                                     if switch else 32)
    tool = k * 32 * (1 if uniform else 1 + (n - 1).bit_length()) if opened else 0
    numeric = (bp if mode in BP else 192 + 1024 * l) if refresh else 0
    return dict(sequence=i, cached_hops=0, mask=(1 << l) - 1 if refresh else 0,
                switch=int(switch), size=header + quota + tool + numeric)
