"""Upstream C implementation with trial-local UID deduplication."""
import ctypes as C
from harness.common import ROOT
from harness.backends.pairing import lib as native

P, I, S, Z = C.c_void_p, C.c_int, C.c_char_p, C.c_size_t
lib = C.CDLL(str(ROOT / '.local/build/capagent/libcapagent.so'))
for name, args, result in [
    ("audit_init", [], I),
    ("runtime_root", [S, I, C.POINTER(I), C.POINTER(C.c_uint64)], P),
    ("runtime_derive", [P, S, I, C.POINTER(I), C.POINTER(C.c_uint64)], P),
    ("audit_free_cap", [P], None),
    ("runtime_make", [P, I, S, Z, P, I, P], I),
    ("runtime_verify_wire", [P, I, S, Z, S, P, P, P], I),
]:
    f = getattr(lib, name)
    f.argtypes, f.restype = args, result
_ready = False

def prepare_issuer():
    global _ready
    if _ready:
        raise RuntimeError('CapAgent issuer already initialized')
    status = lib.audit_init()
    _ready = status == 0
    return status

class CapAgentBackend:
    lib = lib

    def __init__(self, schema, replay):
        if not _ready:
            raise RuntimeError('Initialize the CapAgent issuer before session setup')
        self.replay = replay
        self.buf = C.create_string_buffer(200000)
        self.caps = []
        self.setup = []
        self.n = schema.n
        for hop, ids in enumerate(schema.policy_sets):
            tools = "|".join(
                hex(sum(1 << (i % 64) for i in ids if i // 64 == j)) for j in range((self.n + 63) // 64)
            ).encode()
            st = I()
            ns = C.c_uint64()
            cap = (
                self.lib.runtime_root(tools, 3, C.byref(st), C.byref(ns))
                if hop == 0
                else self.lib.runtime_derive(self.caps[-1], tools, 3, C.byref(st), C.byref(ns))
            )
            if st.value or not cap:
                raise RuntimeError(("CapAgent setup", st.value))
            self.caps.append(cap)
            self.setup.append(
                {
                    "stage": "issue" if hop == 0 else "delegate",
                    "hop": hop + 1,
                    "native_ns": ns.value,
                }
            )

    def prepare(self, envelope):
        ns = C.c_uint64()
        n = lib.runtime_make(self.caps[-1], self.n, envelope, len(envelope),
                             self.buf, len(self.buf), C.byref(ns))
        if n <= 0:
            raise RuntimeError(('CapAgent request', n))
        return self.buf.value, ns.value

    def verify(self, wire, envelope):
        stats = (C.c_uint64 * 3)()
        status = lib.runtime_verify_wire(self.caps[0], self.n, envelope, len(envelope),
                                         wire, self.replay.ptr, native.replay_insert, stats)
        if status:
            raise PermissionError(('CapAgent verify', status))
        return dict(verify_ns=stats[0], cap_core_verify_ns=stats[1], cap_register_ns=stats[2])

    def close(self):
        for cap in reversed(self.caps):
            lib.audit_free_cap(cap)
        self.caps = []
