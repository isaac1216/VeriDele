from harness.config import DEFAULT, load

PARAMS = load('e2')
E2_LENGTHS = tuple(PARAMS['lengths'])
HISTORY_LENGTH = PARAMS['history_length']


def request_values(order, length):
    vals = list(range(1, length + 1))
    if order == 'decreasing':
        vals.reverse()
    elif order == 'mixed':
        for i in range(0, length - 1, 2):
            vals[i], vals[i + 1] = vals[i + 1], vals[i]
    elif order != 'increasing':
        raise ValueError(order)
    return vals


def plan():
    """Each history, R, scheme and round gets a fresh single-leaf tree."""
    from harness.experiments.e1_params import CENTER, SCHEMES, nodes

    points = {}
    for history in PARAMS['orders']:
        for r in E2_LENGTHS:
            steps = [[i % DEFAULT['tool_cycle'], v]
                     for i, v in enumerate(request_values(history, r))]
            points[f'{history}_R{r}'] = dict(
                **CENTER, F=1, D=1, L=1, R=r, history=history,
                Qmax=PARAMS['max_quota'], B=PARAMS['block'], h_D=PARAMS['map_height'],
                arms={scheme: nodes(CENTER, scheme) for scheme in SCHEMES}, steps=steps,
            )
    return dict(conditions=points, axes={'N': [CENTER['N']], 'R': list(E2_LENGTHS)},
                history_length=HISTORY_LENGTH, blocks=DEFAULT['blocks'],
                warmups=DEFAULT['warmups'], measured=DEFAULT['measured'])


