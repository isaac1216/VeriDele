"""Cross-check baseline adapters against reference decisions and replay rules."""
from collections import Counter
from types import SimpleNamespace
from harness.backends.pairing import PairingBackend, Replay
from harness.checks.fdaac_reference import FDAACReference
from harness.backends.capagent import CapAgentBackend, prepare_issuer
from petlib.pack import encode, decode

def schema(n, k, first):
    order = [(first + j) % n for j in range(k + 4)]
    sets = [order[:k + 4 - j] for j in range(k)]
    return SimpleNamespace(n=n, k=k, policy_sets=sets)

def request(tool):
    return tool.to_bytes(4, 'little') + bytes(20)

def accepted(backend, wire, tool):
    try:
        backend.verify(wire, request(tool))
        return True
    except PermissionError:
        return False

def replace_z(wire, other, reference):
    # Same semantic change in both formats. Replace Z by a valid point
    # from a different randomized presentation of the same credential.
    if reference:
        proof = list(decode(wire))
        signature = list(proof[0])
        signature[0] = decode(other)[0][0]
        proof[0] = signature
        return encode(proof)
    # ark-serialize: Signature.z is the first compressed BLS12-381 G1.
    return other[:48] + wire[48:]

def compare(s, totals):
    py = FDAACReference(s)
    rs = PairingBackend('FDAAC-CR', s)
    try:
        for tool in (s.policy_sets[-1][0], s.policy_sets[-1][-1]):
            denied = (tool + 5) % s.n
            assert denied not in s.policy_sets[-1]
            reference = py.show(tool)
            native = rs.prepare(request(tool))[0]
            for kind in ('legal', 'tampered', 'unauthorized', 'wrong-tool'):
                py_wire, rs_wire = reference, native
                if kind == 'tampered':
                    py_wire = replace_z(reference, py.show(tool), True)
                    rs_wire = replace_z(native, rs.prepare(request(tool))[0], False)
                elif kind == 'unauthorized':
                    py_wire = py.show(denied)
                    rs_wire = rs.prepare(request(denied))[0]
                target = denied if kind in ('unauthorized', 'wrong-tool') else tool
                decisions = [py.accepted(py_wire, target), accepted(rs, rs_wire, target)]
                print(s.n, s.k, tool, target, kind, 'python/rust', *decisions, flush=True)
                if decisions != [kind == 'legal'] * 2:
                    raise SystemExit('STOP: unexpected decision or mismatch')
                totals[kind] += 1
    finally:
        rs.close()

def capagent_replay_check():
    s = schema(256, 5, 254)
    seen = Replay()
    b = CapAgentBackend(s, seen)
    try:
        assert [h['stage'] for h in b.setup] == ['issue'] + ['delegate'] * (s.k - 1)
        assert all(h['native_ns'] > 0 and 'python_wall_ns' not in h for h in b.setup)
        w = b.prepare(request(254))[0]
        assert not accepted(b, w, 253) and len(seen) == 0
        assert accepted(b, w, 254) and len(seen) == 1
        assert not accepted(b, w, 254) and len(seen) == 1
        w2 = b.prepare(request(254))[0]
        assert accepted(b, w2, 254) and len(seen) == 2
        print('CapAgent replay checks OK', flush=True)
    finally:
        b.close()
        seen.close()

if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Checks require Python assertions')
    totals = Counter()
    for params in [(16,1,0), (16,5,13), (80,5,76), (128,5,0), (128,16,61), (256,5,251)]:
        compare(schema(*params), totals)
    print('FDAAC-CR paired decisions', dict(totals), flush=True)
    if prepare_issuer():
        raise RuntimeError('CapAgent issuer initialization failed')
    capagent_replay_check()
