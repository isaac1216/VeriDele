"""One cold process per block. No native code is loaded on import."""
import ctypes as c
import json
import os
import struct
import sys

from harness.checks.offline import OfflineGuard
from harness.experiments.e3_ablation import MODES, events, order, plan
from harness.paths import OUTPUT, PROJECT
from harness.public_init import BLOCKS, rounds

Edge = c.c_uint32 * 4
Edges = Edge * 5
Setup = c.c_uint64 * 3
Call = c.c_uint64 * 8
FIELDS = ('prepare_ns', 'verify_ns', 'size', 'cached_hops', 'mask', 'switch', 'sequence', 'ack_ns')


def single_thread():
    if len(os.listdir('/proc/self/task')) != 1:
        raise RuntimeError('E3 requires one worker thread')


def library():
    lib = c.CDLL(str(PROJECT / '.local/target/release/libveridele_crypto.so'))
    for name, args in {
        'init': [c.POINTER(c.c_uint64)], 'round': [c.POINTER(Edges)],
        'open': [c.c_size_t, c.POINTER(Setup)], 'call': [c.c_char_p, c.POINTER(Call)],
    }.items():
        fn = getattr(lib, 'vd_e3_' + name)
        fn.argtypes, fn.restype = args, c.c_int
    return lib


def check(rc, *where):
    if rc:
        raise RuntimeError(('E3 rejected', where, rc))


def measure(lib, p, block, r, position, mode):
    single_thread()
    setup = Setup()
    check(lib.vd_e3_open(MODES.index(mode), setup), block, r, mode)
    calls = []
    for i, step in enumerate(p['steps'], 1):
        stats = Call()
        check(lib.vd_e3_call(struct.pack('<5I', *step), stats), block, r, mode, i)
        row = dict(zip(FIELDS, stats), request=step)
        if not events(mode, i, p).items() <= row.items():
            raise ValueError(('E3 event mismatch', block, r, mode, i, row))
        calls.append(row)
    single_thread()
    return dict(block=block, round=r, position=position, mode=mode, calls=calls,
                holder_ns=setup[0], issue_delegate_ns=setup[1], receipt_ns=setup[2])


def run(block):
    if block not in BLOCKS:
        raise ValueError(block)
    p = plan()
    frozen = OUTPUT / 'metadata/e3-plan.json'
    if block == 1:
        with frozen.open('x') as f:
            json.dump(p, f, indent=2)
    elif json.loads(frozen.read_text()) != p:
        raise ValueError('E3 plan changed')
    edges = Edges(*(Edge(e['tools'], e['upper'], e['quota'], e['depth']) for e in p['edges']))
    lib = library()
    with OfflineGuard(), (OUTPUT / f'raw/E3-{block}.jsonl').open('x') as f:
        single_thread()
        elapsed = c.c_uint64()
        check(lib.vd_e3_init(c.byref(elapsed)), block)
        print(json.dumps(dict(block=block, init_ns=elapsed.value)), file=f)
        for r in [*p['warmups'], *rounds(block)]:
            check(lib.vd_e3_round(edges), block, r)
            for pos, mode in enumerate(order(r), 1):
                trial = measure(lib, p, block, r, pos, mode)
                if r > 0:
                    print(json.dumps(trial), file=f, flush=True)
            print('E3', block, r, flush=True)


if __name__ == '__main__':
    run(int(sys.argv[1]))
