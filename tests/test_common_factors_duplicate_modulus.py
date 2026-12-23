"""Regression test: duplicate modulus in input list must not mask shared prime factor."""
import types
from RsaCtfTool.attacks.multi_keys.common_factors import Attack


def test_duplicate_modulus_does_not_mask_shared_prime():
    p, q, r = 1000003, 1000033, 1000037
    n1, n2 = p * q, p * r
    k1a = types.SimpleNamespace(n=n1, e=65537, p=None, q=None, filename='k1a.pem')
    k1b = types.SimpleNamespace(n=n1, e=65537, p=None, q=None, filename='k1b.pem')
    k2 = types.SimpleNamespace(n=n2, e=65537, p=None, q=None, filename='k2.pem')
    privs, _ = Attack().attack([k1a, k1b, k2], progress=False)
    assert privs is not None
    recovered_ns = {pk.n for pk in privs}
    assert n1 in recovered_ns and n2 in recovered_ns
