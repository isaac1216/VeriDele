"""Untimed BN256 reference for check_baselines.py only."""
import sys
from functools import lru_cache

from petlib.pack import decode, encode
from harness.common import ROOT

sys.path.insert(0, str(ROOT / '.local/fdaac_reference'))
from core.dac_cr import DAC
from core.util import evaluate_polynomial, poly_from_roots

MESSAGE_CAPACITY = 16


@lru_cache(maxsize=None)
def parameters(n):
    dac = DAC(t=n, l_message=MESSAGE_CAPACITY, max_blacklist=32)
    pp = dac.setup()
    pa, trap = dac.ra_keygen()
    order = pp[0][4]
    non = poly_from_roots([], order)
    acc = dac.acc_scheme.AccCom(pa, non)
    return dac, pp, pa, non, acc, evaluate_polynomial(non, trap, order)


class FDAACReference:
    def __init__(self, schema):
        self.dac, self.pp, self.pa, self.non, self.acc, self.eva = parameters(schema.n)
        issuer, self.vk = self.dac.ca_keygen(self.pp)
        self.k = len(schema.policy_sets)
        for hop, tools in enumerate(schema.policy_sets, 1):
            ids = sorted(tools)
            attrs = [f'tool_{i}' for i in ids]
            idx = dict(enumerate(ids))
            sk, pk = self.dac.user_keygen(self.pp)
            nym, secret, pn = self.dac.nym_gen(self.pp, sk, pk)
            if hop == 1:
                vector = [f'tool_{i}' if i in ids else 'DISALLOWED' for i in range(schema.n)]
                self.cred = self.dac.issue_cred(
                    self.pp, self.pa, self.vk, [vector], idx, issuer, nym, MESSAGE_CAPACITY, pn
                )
            else:
                pending = self.dac.delegator(
                    self.pp, self.pa, self.vk, self.cred, attrs, hop, self.secret, pn, idx
                )
                sig, cv, mv, c2, fid, ident, nym, secret, _, uk, scale = self.dac.delegatee(
                    self.pp, self.vk, pending, attrs, secret, nym, sk_P_Return=True
                )
                self.cred = (sig, uk, cv, mv, c2, fid, ident, scale)
            self.nym, self.secret = nym, secret

    def show(self, tool):
        proof = self.dac.proof_cred(
            self.pp, self.pa, self.vk, self.nym, self.secret, self.cred[:1] + self.cred[2:],
            self.k, {0: tool}, [f'tool_{tool}'], self.non, self.eva
        )
        if proof is False:
            raise RuntimeError('FDAAC-CR reference: Show failed')
        return encode(proof)

    def accepted(self, wire, tool):
        return bool(self.dac.verify_proof(
            self.pp, self.pa, self.vk, decode(wire), [f'tool_{tool}'], {0: tool}, self.acc
        ))
