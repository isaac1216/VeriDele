"""Native BLS12-381 benchmark adapters. Python only dispatches calls."""
import atexit
import ctypes as c
from harness.common import ROOT

lib = c.CDLL(str(ROOT / '.local/target/release/libpairing_ffi.so'))
P, U, Z, L, B = c.c_void_p, c.c_uint32, c.c_size_t, c.c_uint64, c.c_char_p
for name, args, result in [
    ('replay_new', [], P), ('replay_free', [P], None),
    ('replay_size', [P], Z), ('replay_insert', [P,B,Z], c.c_int),
    ('bench_public', [U,Z], P), ('bench_release', [P], None),
    ('bench_open', [P,Z,Z,B,P], P), ('bench_close', [P], None),
    ('bench_make', [P,P,B,P,Z,P], Z),
    ('bench_check_show', [P,P,B,B,Z,P], c.c_int),
]:
    f = getattr(lib, name)
    f.argtypes, f.restype = args, result

class Replay:
    """CapAgent UID registry, exported by the common native library."""
    def __init__(self):
        self.ptr = lib.replay_new()

    def __len__(self):
        return lib.replay_size(self.ptr)

    def close(self):
        if self.ptr:
            lib.replay_free(self.ptr)
            self.ptr = None

PARAMETERS = {}

def parameters(mode, n):
    key = (mode, n)
    if key not in PARAMETERS:
        ptr = lib.bench_public({'FDAAC-CR': 2, 'DAC': 3}[mode], n)
        if not ptr:
            raise RuntimeError(('public parameter generation failed', key))
        PARAMETERS[key] = ptr
        atexit.register(lib.bench_release, ptr)
    return PARAMETERS[key]

class PairingBackend:
    def __init__(self, mode, schema):
        self.mode = mode
        self.pp = parameters(mode, schema.n)
        masks = bytes(i in ids for ids in schema.policy_sets for i in range(schema.n))
        stats = (L * (schema.k + 1))()
        self.handle = lib.bench_open(self.pp, schema.n, schema.k, masks, stats)
        if not self.handle:
            raise RuntimeError((mode, 'credential setup failed'))
        self.buf = c.create_string_buffer(131072)
        self.keygen_ns = stats[0]
        self.setup = [dict(stage='issue' if i == 1 else 'delegate', hop=i, native_ns=stats[i])
                      for i in range(1, schema.k + 1)]

    def prepare(self, envelope):
        if len(envelope) < 4:
            raise ValueError('missing tool')
        elapsed = L()
        n = lib.bench_make(self.handle, self.pp, envelope, self.buf, len(self.buf), c.byref(elapsed))
        if not n:
            raise RuntimeError((self.mode, 'show failed'))
        return self.buf[:n], elapsed.value

    def verify(self, wire, envelope):
        if len(envelope) < 4:
            raise ValueError('missing tool')
        stats = (L * 2)()
        status = lib.bench_check_show(self.handle, self.pp, envelope, wire, len(wire), stats)
        if status < 0:
            raise RuntimeError((self.mode, 'native verification failed'))
        if status:
            raise PermissionError((self.mode, 'rejected'))
        return dict(verify_ns=stats[0], revocation_verify_ns=stats[1] or None)

    def close(self):
        if self.handle:
            lib.bench_close(self.handle)
            self.handle = None
