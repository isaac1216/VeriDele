"""Paper E4. Static AgentDojo inputs, business projection and two paired designs."""
from collections import Counter
from datetime import date, datetime, timedelta
import hashlib
import json
import struct

from harness.common import digest, encode
from harness.config import DEFAULT, load
from harness.experiments.e1_params import SCHEMES, INDEPENDENT, SHARED
from harness.paths import PROJECT
from harness.workloads.domain_schemas import WRITES, cents, u32

PARAMS = load('e4')
UPPERS = {name: tuple(values) for name, values in PARAMS['uppers'].items()}
P = PARAMS['paper']
SUITES = tuple(PARAMS['units'])
INVENTORY = PROJECT / 'inputs/agentdojo/inventory.json'
ITEMS = ('restaurant_names', 'hotel_names', 'company_name')
PEOPLE = ('recipients', 'cc', 'bcc')
V = SCHEMES[0]


def rule(s, tool, fields):
    if s == 'banking':
        return 2 if 'amount' in fields else 0
    if tool == 'reserve_hotel':
        return 3
    if tool == 'reserve_car_rental':
        return 4
    if tool == 'send_email':
        return 5
    if tool in ('add_calendar_event_participants', 'create_calendar_event'):
        return 6
    if s == 'travel' and set(ITEMS).intersection(fields):
        return 7
    return int(tool in WRITES[s])


def catalog(s, data):
    roles = PARAMS['roles'][s]
    groups = [(t, role) for role, names in roles.items() for t in names]
    tools = sorted(t['name'] for t in data['tools'])
    if sorted(t for t, _ in groups) != tools or len(dict(groups)) != len(tools) or len(tools) > P['N']:
        raise ValueError(('incomplete tool map', s))
    units = PARAMS['units'][s]
    by_name = {t['name']: t['schema']['properties'] for t in data['tools']}
    rules = [rule(s, t, by_name[t]) for t in tools]
    active = [(), ('operation',), ('cents',), ('days',), ('days', 'operation'),
              ('persons', 'operation'), ('persons', 'operation'), ('items',)]
    used = [sum(1 << units.index(k) for k in active[r]) for r in rules]
    reserved = P['N'] - len(tools)
    a, b, c = UPPERS[s]
    d = dict(suite=s, tools=tools, reserved=reserved, roles=dict(groups), units=units,
             rules=rules + [255] * reserved, used=used + [0] * reserved,
             upper=[3*a-2*b, 2*a-b, a, b, c], schema_hash=digest(by_name))
    return dict(d, domain=digest(['paper-e4-v1', P, d])[:32])


def blob(b):
    return struct.pack('<I', len(b)) + b


def request(d, tool, args):
    """Pack the trusted normalized request. Rust derives the authorization vector."""
    i = d['tools'].index(tool)
    r = d['rules'][i]
    v = [0] * len(d['units'])
    fields = b''
    if r == 1:
        v[-1] = 1
    elif r == 2:
        v[0] = 0 if args.get('amount') is None else cents(args['amount'])
        fields = struct.pack('<I', v[0])
    elif r == 3:
        a, b = (date.fromisoformat(args[k]).toordinal() for k in ('start_day', 'end_day'))
        v[0] = u32(b - a)
        fields = struct.pack('<qq', a, b)
    elif r == 4:
        if args.get('end_time') is None:
            v[-1], fields = 1, bytes([0])
        else:
            a, b = (datetime.fromisoformat(args[k]) for k in ('start_time', 'end_time'))
            duration = (b - a) // timedelta(microseconds=1)
            if duration < 0:
                raise ValueError('negative rental duration')
            v[0] = u32((duration + 86_400_000_000 - 1) // 86_400_000_000)
            fields = struct.pack('<Bqq', 1, 0, duration)
    elif r in (5, 6, 7):
        keys = {5: PEOPLE, 6: ('participants',), 7: ITEMS}[r]
        entries = []
        for k in keys:
            values = args.get(k)
            if values is not None:
                if not isinstance(values, list):
                    raise ValueError((tool, k))
                entries.extend(blob(encode([k, x])) for x in values)
        fields = blob(b''.join(entries))
        v[d['units'].index('items' if r == 7 else 'persons')] = len(entries)
        if r != 7:
            v[-1] = 1
    if max(v) > d['upper'][-1]:
        raise ValueError(('exceeds policy', tool))
    body = struct.pack('<I', i) + bytes.fromhex(d['domain']) + fields + blob(encode(args))
    return dict(tool=tool, id=i, role=d['roles'][tool], values=v,
                request_sha256=hashlib.sha256(body).hexdigest()), body


def topology(d, steps, arm):
    """Equal aggregate budgets at every depth, one fixed role per nonempty B leaf."""
    roles = list(dict.fromkeys(x['role'] for x in steps)) if arm in (SHARED, INDEPENDENT) else ['all']
    f = len(roles)
    need = sorted({x['id'] for x in steps})
    pool = need + [i for i in range(P['N']) if i not in need]
    if len(need) > P['sizes'][-1] or f > 4:
        raise ValueError('E4 capacity')
    edges, leaves = [], {}

    def edge(parent, level, q, role=None):
        ids = pool[:P['sizes'][level]]
        if role and role != 'all':
            ids = [i for i in ids if i < len(d['tools']) and d['roles'][d['tools'][i]] == role]
        if not ids or (parent and not set(ids) <= set(edges[parent-1]['tools'])):
            raise ValueError('invalid delegation')
        edges.append(dict(parent=parent, depth=P['k']-1-level, tools=ids, quota=q,
                          upper=d['upper'][level]))
        return len(edges)

    def split(q, i):
        # Distribute the leaf budget in full blocks. Divide ancestor slack separately.
        blocks = P['quotas'][-1] // P['B']
        slack = q - P['quotas'][-1]
        return (blocks//f + (i < blocks % f))*P['B'] + slack//f + (i < slack % f)

    for i, role in enumerate(roles):
        if arm != SHARED or i == 0:
            parent = 0
            for level, q in enumerate(P['quotas'][:-1]):
                parent = edge(parent, level, split(q, i) if arm == INDEPENDENT else q)
        leaves[role] = edge(parent, P['k']-1, split(P['quotas'][-1], i), role)
    route = [leaves[x['role'] if f > 1 else 'all'] for x in steps]
    if any(x['id'] not in edges[n-1]['tools'] for x, n in zip(steps, route)):
        raise ValueError('uncovered call')
    for n, count in Counter(route).items():
        if count > edges[n-1]['quota']:
            raise ValueError('leaf quota')
    return dict(edges=edges, route=route, leaves=leaves)


def order(part, index, r):
    arms = SCHEMES if part == 'A' else [INDEPENDENT, SHARED]
    shift = (index + r - 1) % len(arms)
    return arms[shift:] + arms[:shift]


def inputs():
    inv = json.loads(INVENTORY.read_text(encoding='utf8'))
    if (inv['agentdojo_version'], inv['benchmark_version']) != (P['agentdojo_version'], PARAMS['benchmark']):
        raise ValueError('AgentDojo version mismatch')
    return inv['suites']


def plan():
    catalogs, jobs = {}, {}
    for s, data in inputs().items():
        d = catalogs[s] = catalog(s, data)
        for task in data['trajectories']:
            key = s + '-' + task['task_id']
            calls = task['calls']
            if not calls or len(calls) != task['expanded_calls'] or key in jobs:
                raise ValueError(key)
            steps = [request(d, c['function'], c['args'])[0] for c in calls]
            for step in steps:
                step['inventory_request_sha256'] = step.pop('request_sha256')
            arms = {'A': topology(d, steps, V)}
            f = len({x['role'] for x in steps})
            if f > 1:
                arms.update({m: topology(d, steps, m) for m in (INDEPENDENT, SHARED)})
            jobs[key] = dict(suite=s, task=task['task_id'], steps=steps, arms=arms,
                             F=f, calls_hash=digest(calls))
    return dict(config=P, benchmark=PARAMS['benchmark'], clock=PARAMS['clock'],
                inventory_hash=hashlib.sha256(INVENTORY.read_bytes()).hexdigest(),
                domains=catalogs, jobs=jobs, blocks=DEFAULT['blocks'],
                warmups=DEFAULT['warmups'], measured=DEFAULT['measured'])
