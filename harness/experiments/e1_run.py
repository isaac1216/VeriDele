"""Serial E1/E2 worker. Each process owns one cold block of one experiment."""
import ctypes as c
import hashlib
import json
import os
import struct
import sys
from types import SimpleNamespace

from harness.backends.capagent import CapAgentBackend, prepare_issuer
from harness.backends.pairing import PairingBackend, Replay, parameters
from harness.checks.offline import OfflineGuard
from harness.experiments.e1_params import SCHEMES, ordered_arms, plan as e1_plan
from harness.experiments.e2_sessions import plan as e2_plan
from harness.paths import OUTPUT, PROJECT
from harness.public_init import BLOCKS, rounds, timed

V, CAP, *PAIRING = SCHEMES
VD = c.CDLL(str(PROJECT / '.local/target/release/libveridele_crypto.so'))
Z, U, H = c.c_size_t, c.c_uint32, c.c_uint8
EdgeStats, CallStats = c.c_uint64 * 4, c.c_uint64 * 8
for name, args in {
    'init': [], 'catalog': [Z, U, U, H, Z], 'open': [Z, U, Z],
    'edge': [Z, Z, U, U, H, c.POINTER(EdgeStats)],
    'call': [Z, c.c_char_p, c.POINTER(CallStats)],
}.items():
    fn = getattr(VD, 'vd_e1_' + name)
    fn.argtypes, fn.restype = args, c.c_int


def checked(status):
    if status:
        raise RuntimeError(('VeriDele measurement', status))


def single_thread():
    if len(os.listdir('/proc/self/task')) != 1:
        raise RuntimeError('Measurement requires a single worker thread')


def initialize(work, block, exp):
    catalogs = {}
    for point in work['conditions'].values():
        key = point['N'], point['Qmax'], point['B'], point['h_D']
        catalogs[key] = max(catalogs.get(key, 0), point['D'])

    def publish():
        checked(VD.vd_e1_init())
        for config, count in sorted(catalogs.items()):
            checked(VD.vd_e1_catalog(*config, count))
        return 0

    samples = [timed(exp, block, V, None, publish),
               timed(exp, block, CAP, None, prepare_issuer)]
    for mode in PAIRING:
        for n in work['axes']['N']:
            def prepare():
                parameters(mode, n)
                return 0
            samples.append(timed(exp, block, mode, n, prepare))
    return samples


def tree(p, edges):
    checked(VD.vd_e1_open(p['N'], p['Qmax'], p['D']))
    hops = []
    for node, e in enumerate(edges, 1):
        stats = EdgeStats()
        checked(VD.vd_e1_edge(e['parent'], e['tools'], e['upper'], e['quota'],
                              e['depth'], c.byref(stats)))
        hops.append(dict(node=node, keygen_ns=stats[0], issue_ns=stats[1],
                         receive_ns=stats[2], native_ns=sum(stats[:3]), handoff_bytes=stats[3]))
    return hops


def invoke(node, backend, req, r):
    if backend is None:
        stats = CallStats()
        checked(VD.vd_e1_call(node, req, c.byref(stats)))
        if stats[6] != r:
            raise ValueError('Unexpected leaf sequence')
        return dict(prepare_ns=stats[0], verify_ns=stats[1], size=stats[2],
                    cached_hops=stats[3], mask=stats[4], switch=stats[5], confirm_ns=stats[7])
    wire, prep = backend.prepare(req)
    return dict(prepare_ns=prep, size=len(wire), **backend.verify(wire, req))


def trial(point, arm, steps):
    edges = point['arms'][arm]
    leaves = [i for i, e in enumerate(edges, 1) if not e['depth']]
    backend = replay = None
    keygen = 0
    try:
        if arm in SCHEMES[1:]:
            sets = [list(range(e['tools'])) for e in edges]
            schema = SimpleNamespace(n=point['N'], k=point['k'], policy_sets=sets)
            if arm == CAP:
                replay = Replay()
                backend = CapAgentBackend(schema, replay)
            else:
                backend = PairingBackend(arm, schema)
                keygen = backend.keygen_ns
            hops = backend.setup
        else:
            hops = tree(point, edges)
        calls = []
        for r, (tool, value) in enumerate(steps, 1):
            req = struct.pack('<II', tool, value)
            for leaf, node in enumerate(leaves, 1):
                result = invoke(node, backend, req, r)
                if replay is not None and len(replay) != r:
                    raise ValueError('CapAgent registry size')
                calls.append(dict(seq=len(calls)+1, leaf=leaf, node=node, r=r,
                                  tool=tool, value=value, request_sha256=hashlib.sha256(req).hexdigest(),
                                  **result))
        # Pairing adapters time holder material separately. Tree edges include it.
        return dict(hops=hops, separate_keygen_ns=keygen, calls=calls)
    finally:
        if backend is not None:
            backend.close()
        if replay is not None:
            replay.close()


def measure(block, exp='E1'):
    if block not in BLOCKS:
        raise ValueError(block)
    work = {'E1': e1_plan, 'E2': e2_plan}[exp]()
    meta = OUTPUT / f'metadata/{exp.lower()}-plan.json'
    if block == 1:
        with meta.open('x') as stream:
            json.dump(work, stream, indent=2)
    if json.loads(meta.read_text()) != work:
        raise ValueError(f'{exp} plan changed')
    single_thread()
    samples = initialize(work, block, exp)
    with (OUTPUT / f'raw/{exp}-{block}-init.json').open('x') as stream:
        json.dump(samples, stream, indent=2)
    from harness.analysis.e1 import validate
    with OfflineGuard(), (OUTPUT / f'raw/{exp}-{block}.jsonl').open('x') as stream:
        for index, (key, point) in enumerate(work['conditions'].items()):
            print(exp, block, key, flush=True)
            steps = point['steps'] if exp == 'E2' else work['steps']
            for r in (*work['warmups'], *rounds(block)):
                for position, arm in enumerate(ordered_arms(point, index, r)):
                    single_thread()
                    a = dict(condition=key, arm=arm, block=block, round=r, position=position,
                             **trial(point, arm, steps))
                    single_thread()
                    if r > 0:
                        stream.write(json.dumps(a, separators=(',', ':')) + '\n')
                        stream.flush()
                    validate(a, point, steps)


if __name__ == '__main__':
    measure(int(sys.argv[1]), sys.argv[2] if len(sys.argv) > 2 else 'E1')
