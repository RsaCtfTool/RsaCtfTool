#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Implicit factoring of two (or more) RSA moduli whose prime factors share
most significant bits (MSBs), following:

    Jean-Charles Faugère, Raphaël Marinier, Guénaël Renault,
    "Implicit Factoring with Shared Most Significant and Middle Bits",
    PKC 2010.

Given N1 = p1*q1 and N2 = p2*q2 of the same bit-size n, if p1 and p2 share
t most significant bits, the vector v0 = (q1*K, q2*K, q1*q2*(p2-p1)) is a
member of the 2-dimensional lattice spanned by the rows of

    M = [ K   0   N2 ]
        [ 0   K  -N1 ]

with K = round(2**(n - t + 0.5)). The shared MSBs cancel out of (p2-p1),
making v0 short; the paper proves it is the *shortest* vector of this
lattice as soon as t >= 2*alpha + 3, where alpha is the bit-size of
q1, q2. A 2-dimensional lattice reduction (exact Lagrange/Gauss
reduction) then recovers v0, and dividing its first two coordinates by K
recovers q1 and q2.

This module does not know t or alpha in advance (RsaCtfTool only hands
attacks a list of public keys), so it brute-forces t over the full range
of plausible values and accepts any candidate that actually divides both
moduli. This only reproduces the rigorous k=2 construction (Theorem 1 of
the paper); the heuristic k>=3 and shared-middle-bits generalizations are
not implemented here.
"""

from itertools import combinations

from RsaCtfTool.attacks.abstract_attack import AbstractAttack


def _gauss_reduce(v1, v2):
    """Exact Lagrange/Gauss reduction of a 2-dimensional integer lattice.

    Returns a reduced basis (b1, b2) with ||b1|| = lambda_1(L) (the
    shortest vector of the lattice).
    """

    def dot(a, b):
        return sum(x * y for x, y in zip(a, b))

    v1, v2 = list(v1), list(v2)
    if dot(v1, v1) > dot(v2, v2):
        v1, v2 = v2, v1

    while True:
        n1 = dot(v1, v1)
        if n1 == 0:
            break
        m = round(dot(v1, v2) / n1)
        if m == 0:
            break
        v2 = [a - m * b for a, b in zip(v2, v1)]
        if dot(v2, v2) < dot(v1, v1):
            v1, v2 = v2, v1

    return tuple(v1), tuple(v2)


def _try_recover_factors(N1, N2, n, t):
    """One lattice attempt for a given guess of t. Returns (q1, q2) or None."""
    K = round(2 ** (n - t + 0.5))
    if K <= 0:
        return None

    v1 = (K, 0, N2)
    v2 = (0, K, -N1)
    b1, b2 = _gauss_reduce(v1, v2)

    for cand in (b1, b2):
        a, b, _c = cand
        if K == 0 or a % K != 0 or b % K != 0:
            continue
        q1, q2 = abs(a // K), abs(b // K)
        if q1 in (0, 1) or q2 in (0, 1):
            continue
        if N1 % q1 == 0 and N2 % q2 == 0:
            return q1, q2
        if N1 % q2 == 0 and N2 % q1 == 0:
            return q2, q1
    return None


def implicit_factor_pair(N1, N2, min_t=8, t_step=1):
    """
    Try to factor N1, N2 assuming their prime factors share an unknown
    number of most significant bits. Scans t from the largest plausible
    value down to min_t, returning the first (q1, q2) that actually
    divides (N1, N2), or None.
    """
    n = max(N1.bit_length(), N2.bit_length())
    if N1 == N2:
        return None

    # t must leave room for at least a couple of bits of entropy in the
    # qi's (alpha >= 1), and the rigorous bound is t >= 2*alpha + 3, so
    # scanning from just under n down to min_t covers every case where
    # the attack can possibly succeed.
    for t in range(n - 1, min_t - 1, -t_step):
        result = _try_recover_factors(N1, N2, n, t)
        if result:
            return result
    return None


class Attack(AbstractAttack):
    def __init__(self, timeout=60):
        super().__init__(timeout)
        self.speed = AbstractAttack.speed_enum["medium"]

    def attack(self, publickeys, cipher=[], progress=True):
        """Implicit factoring attack: recovers p, q for pairs of RSA moduli
        whose (unknown) prime factors share an unknown number of most
        significant bits (Faugère-Marinier-Renault, PKC 2010, Theorem 1).
        """
        if not isinstance(publickeys, list) or len(publickeys) < 2:
            return None, None

        priv_keys = []
        solved_indices = set()

        # Only moduli of the same bit-length are candidates: the paper's
        # construction assumes N1, N2 have the same bit-size n.
        for i, j in combinations(range(len(publickeys)), 2):
            if i in solved_indices and j in solved_indices:
                continue
            pub_i, pub_j = publickeys[i], publickeys[j]
            if pub_i.n == pub_j.n:
                continue
            if abs(pub_i.n.bit_length() - pub_j.n.bit_length()) > 1:
                continue

            result = implicit_factor_pair(pub_i.n, pub_j.n)
            if not result:
                continue
            q1, q2 = result

            for idx, pub, q in ((i, pub_i, q1), (j, pub_j, q2)):
                if idx in solved_indices:
                    continue
                p = pub.n // q
                if p * q != pub.n:
                    continue
                priv_key, _ = self.create_private_key_from_pqe(p, q, pub.e, pub.n)
                if priv_key is not None:
                    priv_keys.append(priv_key)
                    solved_indices.add(idx)
                    self.logger.info(
                        f"[*] Found factors sharing MSBs for {getattr(pub, 'filename', None) or idx}"
                    )

        priv_keys = list(set(priv_keys)) if priv_keys else None
        return (priv_keys, None)

    def test(self):
        from Crypto.PublicKey import RSA
        from Crypto.Util import number
        from RsaCtfTool.lib.keys_wrapper import PublicKey

        # Build two 512-bit RSA moduli N1 = p1*q1, N2 = p2*q2 whose p's
        # share their top 220 bits (q's are 64-bit primes => bound is
        # 2*64+3 = 131 shared bits, comfortably satisfied by 220).
        import random
        from sympy import isprime, nextprime

        random.seed(1234567)
        p_bits, alpha, shared_t = 448, 64, 220
        suffix_bits = p_bits - shared_t

        while True:
            prefix = random.getrandbits(p_bits - suffix_bits) << suffix_bits
            p1_candidate = prefix | random.getrandbits(suffix_bits) | 1
            p2_candidate = prefix | random.getrandbits(suffix_bits) | 1
            if p1_candidate == p2_candidate:
                continue
            p1 = p1_candidate if isprime(p1_candidate) else nextprime(p1_candidate)
            p2 = p2_candidate if isprime(p2_candidate) else nextprime(p2_candidate)
            if p1 == p2 or p1.bit_length() != p2.bit_length():
                continue
            q1 = number.getPrime(alpha)
            q2 = number.getPrime(alpha)
            n1, n2 = p1 * q1, p2 * q2
            if n1.bit_length() == n2.bit_length():
                break

        e = 65537
        key1 = RSA.construct((n1, e))
        key2 = RSA.construct((n2, e))
        pub1 = PublicKey(key1.publickey().export_key().decode())
        pub2 = PublicKey(key2.publickey().export_key().decode())

        priv_keys, _ = self.attack([pub1, pub2], progress=False)

        return (
            priv_keys is not None
            and len(priv_keys) == 2
            and {k.n for k in priv_keys} == {n1, n2}
        )
