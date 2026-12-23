"""Regression tests for is_pow2(0) and negative integers."""
from RsaCtfTool.lib.number_theory import is_pow2


def test_is_pow2_rejects_zero_and_negatives():
    assert is_pow2(0) is False
    assert is_pow2(-4) is False
    assert is_pow2(1) is True
    assert is_pow2(8) is True
    assert is_pow2(6) is False
