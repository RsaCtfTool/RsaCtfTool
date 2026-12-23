"""Regression tests for empty/None FactorDB factor list responses."""
from types import SimpleNamespace
from unittest.mock import patch
from RsaCtfTool.attacks.single_key.factordb import Attack


def test_factordb_handles_empty_and_none_responses():
    atk = Attack()
    pub = SimpleNamespace(n=15, e=65537, p=None, q=None)
    for bad in ([], None):
        with patch("RsaCtfTool.attacks.single_key.factordb.getfdb", return_value=bad):
            assert atk.attack(pub) == (None, None)
