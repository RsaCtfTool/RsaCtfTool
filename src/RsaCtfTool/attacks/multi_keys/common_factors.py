#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from RsaCtfTool.attacks.abstract_attack import AbstractAttack
from RsaCtfTool.lib.number_theory import gcd, list_prod
from RsaCtfTool.lib.keys_wrapper import PrivateKey


class Attack(AbstractAttack):
    def __init__(self, timeout=60):
        super().__init__(timeout)
        self.speed = AbstractAttack.speed_enum["fast"]

    def attack(self, publickeys, cipher=[], progress=True):
        """Common factor attack"""
        if not isinstance(publickeys, list):
            return None, None

        pubs = [pub.n for pub in publickeys]
        # Deduplicate moduli before product so duplicate keys do not mask shared primes (gcd(n1, n1*n2) == n1)
        unique_pubs = list(dict.fromkeys(pubs))
        # Try to find the gcd between each pair of moduli and resolve the private keys if gcd > 1
        priv_keys = []
        M = list_prod(tuple(unique_pubs))
        for i in range(0, len(pubs)):
            pub = pubs[i]
            p = gcd(pub, M // pub)
            if pub > p > 1:
                x = publickeys[i]
                x.p = p
                x.q = pub // p
                # update each attackobj with a private_key
                priv_key_1 = PrivateKey(int(x.p), int(x.q), int(x.e), int(x.n))
                if priv_key_1.key is not None:
                    priv_keys.append(priv_key_1)
                self.logger.info(f"[*] Found common factor in modulus for {x.filename}")

        priv_keys = list(set(priv_keys))
        if not priv_keys:
            priv_keys = None

        return (priv_keys, None)

    def test(self):
        from RsaCtfTool.lib.keys_wrapper import PublicKey

        # Two moduli sharing one 256-bit prime.
        key_1 = """-----BEGIN PUBLIC KEY-----
MFswDQYJKoZIhvcNAQEBBQADSgAwRwJAXsYatEUEBniVPUwbEHhTuDL1CfDqCCQu
pYGag4J7CC1uxD25dVJzLSn0Wfzim578bWQbiGVSIXkYjxrXWrusKwIDAQAB
-----END PUBLIC KEY-----"""
        key_2 = """-----BEGIN PUBLIC KEY-----
MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBAJJyxJ4wwVfZrUaAM8esE+MmLXqah/HI
7bE2mqD0y8ut5MdOU+RqHFy98ffFUCTYFavtYqOzwI8PrHNRWmoY6JcCAwEAAQ==
-----END PUBLIC KEY-----"""

        priv_keys, _ = self.attack(
            [PublicKey(key_1), PublicKey(key_2)], progress=False
        )
        return priv_keys is not None and len(priv_keys) == 2
