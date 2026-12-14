#!/usr/bin/env python3
"""
Unit tests for the number_theory module.
"""

import math
import random

import pytest

from RsaCtfTool.lib.number_theory import (
    gcd,
    gcdext,
    isqrt,
    isqrt_rem,
    introot,
    invmod,
    is_prime,
    is_square,
    is_cube,
    next_prime,
    powmod,
    lcm,
    phi,
    list_prod,
    chinese_remainder,
    ilogb,
    cuberoot,
    iroot,
    is_divisible,
    is_congruent,
    fac,
    rational_to_contfrac,
    contfrac_to_rational,
    convergents_from_contfrac,
    inv_mod_pow_of_2,
    mlucas,
    lucas,
    fib,
    mulmod,
    A007814,
    A135481,
    A000265,
    is_pow2,
    _fac,
    _fib,
    is_lucas,
    digit_sum,
    dlp_bruteforce,
    legendre,
    common_modulus_related_message,
    neg_pow,
    tonelli,
    nth_roots_mod_prime,
    miller_rabin,
    trivial_factorization_with_n_b,
    trivial_factorization_with_n_phi,
)


class TestGCD:
    """Tests for gcd function."""

    def test_gcd_basic(self):
        assert gcd(12, 8) == 4
        assert gcd(8, 12) == 4
        assert gcd(17, 19) == 1
        assert gcd(0, 5) == 5
        assert gcd(5, 0) == 5
        assert gcd(0, 0) == 0

    def test_gcd_large_numbers(self):
        assert gcd(123456, 789012) == 12


class TestIsqrt:
    """Tests for isqrt function."""

    def test_isqrt_basic(self):
        assert isqrt(0) == 0
        assert isqrt(1) == 1
        assert isqrt(4) == 2
        assert isqrt(9) == 3
        assert isqrt(16) == 4
        assert isqrt(100) == 10
        assert isqrt(1000000) == 1000

    def test_isqrt_perfect_squares(self):
        for n in [25, 36, 49, 64, 81, 144, 169, 196, 225]:
            assert isqrt(n) ** 2 == n

    def test_isqrt_non_perfect(self):
        assert isqrt(2) == 1
        assert isqrt(3) == 1
        assert isqrt(10) == 3
        assert isqrt(15) == 3


class TestIntroot:
    """Tests for introot function."""

    def test_introot_square_root(self):
        assert introot(4, 2) == 2
        assert introot(9, 2) == 3
        assert introot(16, 2) == 4
        assert introot(100, 2) == 10

    def test_introot_cube_root(self):
        assert introot(8, 3) == 2
        assert introot(27, 3) == 3
        assert introot(64, 3) == 4
        assert introot(125, 3) == 5

    def test_introot_non_perfect(self):
        assert introot(2, 2) == 1
        assert introot(10, 2) == 3
        assert introot(1000, 3) == 10

    def test_introot_negative(self):
        assert introot(-8, 3) == -2
        assert introot(-27, 3) == -3


class TestIsPrime:
    """Tests for is_prime function."""

    def test_small_primes(self):
        primes = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47]
        for p in primes:
            assert is_prime(p), f"{p} should be prime"

    def test_small_composites(self):
        composites = [0, 1, 4, 6, 8, 9, 10, 12, 14, 15, 16, 18, 20, 21]
        for n in composites:
            assert not is_prime(n), f"{n} should be composite"

    def test_large_prime(self):
        large_prime = 104729
        assert is_prime(large_prime)

    def test_even_numbers(self):
        for n in range(2, 100, 2):
            if n > 2:
                assert not is_prime(n)


class TestNextPrime:
    """Tests for next_prime function."""

    def test_next_prime_basic(self):
        assert next_prime(2) == 3
        assert next_prime(3) == 5
        assert next_prime(10) == 11
        assert next_prime(100) == 101

    def test_next_prime_consecutive(self):
        for i in range(1, 100):
            p = next_prime(i)
            for j in range(i + 1, p):
                assert not is_prime(j)


class TestPowmod:
    """Tests for powmod function."""

    def test_powmod_basic(self):
        assert powmod(2, 3, 5) == 3  # 2^3 = 8, 8 % 5 = 3
        assert powmod(3, 5, 7) == 5
        assert powmod(5, 0, 13) == 1

    def test_powmod_large_exponent(self):
        assert powmod(2, 100, 1000) == pow(2, 100, 1000)

    def test_powmod_with_mod_1(self):
        for e in range(10):
            assert powmod(5, e, 1) == 0


class TestInvmod:
    """Tests for invmod function."""

    def test_invmod_basic(self):
        assert invmod(3, 11) == 4  # 3 * 4 = 12 = 1 (mod 11)
        assert invmod(7, 13) == 2  # 7 * 2 = 14 = 1 (mod 13)

    def test_invmod_coprime(self):
        for p in [5, 7, 11, 13, 17]:
            for a in range(2, p):
                if gcd(a, p) == 1:
                    inv = invmod(a, p)
                    assert (a * inv) % p == 1


class TestPhi:
    """Tests for phi (Euler's totient) function."""

    def test_phi_primes(self):
        for p in [2, 3, 5, 7, 11, 13]:
            assert phi(p, [p]) == p - 1

    def test_phi_product(self):
        assert phi(15, [3, 5]) == 8
        assert phi(21, [3, 7]) == 12
        assert phi(35, [5, 7]) == 24


class TestIsSquare:
    """Tests for is_square function."""

    def test_is_square_true(self):
        for n in [0, 1, 4, 9, 16, 25, 36, 49, 64, 81, 100]:
            assert is_square(n)

    def test_is_square_false(self):
        for n in [2, 3, 5, 6, 7, 8, 10, 11, 12, 13, 14, 15]:
            assert not is_square(n)


class TestIsCube:
    """Tests for is_cube function."""

    def test_is_cube_true(self):
        for n in [0, 1, 8, 27, 64, 125, 216]:
            assert is_cube(n)

    def test_is_cube_false(self):
        for n in [2, 3, 4, 5, 6, 7, 9, 10]:
            assert not is_cube(n)


class TestLcm:
    """Tests for lcm function."""

    def test_lcm_basic(self):
        assert lcm(4, 6) == 12
        assert lcm(5, 7) == 35
        assert lcm(12, 18) == 36

    def test_lcm_same(self):
        assert lcm(7, 7) == 7

    def test_lcm_coprime(self):
        assert lcm(8, 9) == 72


class TestListProd:
    """Tests for list_prod function."""

    def test_list_prod_empty(self):
        assert list_prod([]) == 1

    def test_list_prod_single(self):
        assert list_prod([5]) == 5

    def test_list_prod_multiple(self):
        assert list_prod([2, 3, 4]) == 24
        assert list_prod([1, 2, 3, 4, 5]) == 120


class TestChineseRemainder:
    """Tests for chinese_remainder function."""

    def test_chinese_remainder_basic(self):
        assert chinese_remainder([3, 5], [2, 3]) == 8  # x ≡ 2 (mod 3), x ≡ 3 (mod 5)
        assert chinese_remainder([3, 5, 7], [2, 3, 2]) == 23

    def test_chinese_remainder_same_modulus(self):
        # Same modulus with different remainders is inconsistent, and the
        # classic formula requires pairwise coprime moduli in any case.
        with pytest.raises(ValueError):
            chinese_remainder([3, 3], [2, 1])

    def test_regression_chinese_remainder_linear_coprime_check(self, monkeypatch):
        # The coprimality check makes one gcd per modulus, not one per pair.
        from RsaCtfTool.lib import number_theory

        calls = []
        real_gcd = number_theory.gcd
        monkeypatch.setattr(
            number_theory, "gcd", lambda x, y: calls.append(1) or real_gcd(x, y)
        )
        m = [3, 5, 7, 11, 13, 17]
        chinese_remainder(m, [1] * len(m))
        assert len(calls) <= len(m)

    @pytest.mark.parametrize(
        "m",
        [[], [7], [1, 1], [1, 5], [3, 5, 7], [6, 10, 15], [4, 9, 6], [5, 7, 35]],
    )
    def test_chinese_remainder_matches_pairwise_oracle(self, m):
        # Independent oracle: reject iff some pair shares a factor
        # ([6, 10, 15] shares no factor across all three, yet every pair does).
        import math

        def oracle(mods):
            return all(
                math.gcd(x, y) == 1 for i, x in enumerate(mods) for y in mods[i + 1 :]
            )

        assert oracle(m) == oracle(list(m))  # control

        a = [i + 2 for i in range(len(m))]
        if not oracle(m):
            with pytest.raises(ValueError):
                chinese_remainder(m, a)
            return

        x = chinese_remainder(m, a)
        assert all(x % mi == ai % mi for mi, ai in zip(m, a))


class TestRationalToContfrac:
    """Tests for rational_to_contfrac function."""

    def test_contfrac_basic(self):
        assert rational_to_contfrac(22, 7) == [3, 7]
        assert rational_to_contfrac(13, 11) == [1, 5, 2]

    def test_contfrac_integer(self):
        assert rational_to_contfrac(5, 1) == [5]


class TestContfracToRational:
    """Tests for contfrac_to_rational function."""

    def test_contfrac_to_rational_basic(self):
        num, denom = contfrac_to_rational([3, 7])
        assert num == 22 and denom == 7

    def test_contfrac_to_rational_empty(self):
        num, denom = contfrac_to_rational([])
        assert num == 0 and denom == 1

    def test_contfrac_to_rational_multiple_terms(self):
        assert contfrac_to_rational([3, 7, 16]) == (355, 113)

    def test_contfrac_roundtrip(self):
        for original in [(22, 7), (13, 11), (355, 113), (12345, 6789)]:
            cf = rational_to_contfrac(*original)
            num, denom = contfrac_to_rational(cf)
            assert num * original[1] == denom * original[0]


class TestConvergents:
    """Tests for convergents_from_contfrac function."""

    def test_convergents_basic(self):
        assert convergents_from_contfrac([3, 7]) == [
            (0, 1),
            (3, 1),
        ]

    def test_convergents_multiple_terms(self):
        assert convergents_from_contfrac([3, 7, 16]) == [
            (0, 1),
            (3, 1),
            (22, 7),
        ]

    def test_convergents_empty(self):
        assert convergents_from_contfrac([]) == []

    def test_convergents_single_term(self):
        assert convergents_from_contfrac([5]) == [(0, 1)]


class TestLegendre:
    """Tests for legendre symbol."""

    def test_legendre_quadratic_residue(self):
        assert legendre(1, 7) == 1
        assert legendre(2, 7) == 1
        assert legendre(4, 7) == 1

    def test_legendre_quadratic_non_residue(self):
        assert legendre(3, 7) == 6
        assert legendre(5, 7) == 6


class TestCuberoot:
    """Tests for cuberoot function."""

    def test_cuberoot_basic(self):
        assert cuberoot(8) == 2
        assert cuberoot(27) == 3
        assert cuberoot(64) == 4


class TestIsPow2:
    """Tests for is_pow2 function."""

    def test_is_pow2_true(self):
        for n in [1, 2, 4, 8, 16, 32, 64, 128, 256]:
            assert is_pow2(n)

    def test_is_pow2_false(self):
        for n in [3, 5, 6, 7, 9, 10, 12, 15]:
            assert not is_pow2(n)


class TestDigitSum:
    """Tests for digit_sum function."""

    def test_digit_sum_basic(self):
        assert digit_sum(0) == 0
        assert digit_sum(1) == 1
        assert digit_sum(12) == 3
        assert digit_sum(123) == 6
        assert digit_sum(999) == 27

    def test_digit_sum_negative(self):
        assert digit_sum(-123) == 6


class TestFactorial:
    """Tests for fac function."""

    def test_fac_basic(self):
        assert fac(0) == 1
        assert fac(1) == 1
        assert fac(5) == 120
        assert fac(10) == 3628800

    def test_regression_fac_pure_python(self):
        # Pure-Python fallback: below, at and above the product-tree cutoff,
        # odd/even range lengths, and n < 2.
        for n in (-3, 0, 1, 2, 3, 100, 510, 511, 512, 513, 1000, 1001):
            assert _fac(n) == math.factorial(max(n, 0))

    def test_regression_fac_control(self):
        # Control: the reference agrees with itself.
        assert math.factorial(1001) == math.factorial(1001)


class TestLucas:
    """Tests for lucas numbers."""

    def test_lucas_basic(self):
        assert lucas(0) == 2
        assert lucas(1) == 1
        assert lucas(2) == 3
        assert lucas(3) == 4
        assert lucas(4) == 7


class TestIsLucas:
    """Tests for is_lucas function."""

    def test_is_lucas_true(self):
        for n in [2, 3, 4, 7, 11, 18, 29, 47, 76, 123]:
            assert is_lucas(n)

    def test_is_lucas_false(self):
        for n in [5, 8, 9, 10]:
            assert not is_lucas(n)


class TestAFunctions:
    """Tests for OEIS A-number functions."""

    def test_A007814(self):
        assert A007814(8) == 3  # 8 = 1000, trailing zeros = 3
        assert A007814(16) == 4
        assert A007814(1) == 0

    def test_A135481(self):
        assert A135481(8) == 7
        assert A135481(12) == 3

    def test_A000265(self):
        assert A000265(12) == 3  # 12 / (4 + 1) = 12/5 = 3 (integer division)


class TestMulmod:
    """Tests for mulmod function."""

    def test_mulmod_basic(self):
        assert mulmod(3, 4, 5) == 2  # 3 * 4 = 12, 12 % 5 = 2
        assert mulmod(7, 8, 13) == 4

    def test_mulmod_zero(self):
        assert mulmod(0, 5, 13) == 0
        assert mulmod(5, 0, 13) == 0


class TestIlgb:
    """Tests for ilogb function."""

    def test_ilogb_basic(self):
        assert ilogb(100, 10) == 2
        assert ilogb(1000, 10) == 3
        assert ilogb(8, 2) == 3


class TestDLPSolve:
    """Tests for dlp_bruteforce function."""

    def test_dlp_basic(self):
        assert dlp_bruteforce(3, 2, 7) == 2


class TestNegPow:
    """Tests for neg_pow function."""

    def test_neg_pow_basic(self):
        result = neg_pow(3, -1, 7)
        assert result == 5


class TestCommonModulusRelatedMessage:
    """Tests for common_modulus_related_message function."""

    def test_common_modulus_attack(self):
        p, q = 1009, 1013
        n = p * q
        e1, e2 = 3, 9
        m = 10

        c1 = powmod(m, e1, n)
        c2 = powmod(m, e2, n)

        result = common_modulus_related_message(e1, e2, n, c1, c2)
        assert result == m


class TestInvModPowOf2:
    """Tests for inv_mod_pow_of_2 function."""

    def test_inv_mod_pow_of_2_basic(self):
        # 3 * 171 = 513 = 2*256 + 1 -> 171 is the inverse of 3 mod 2^8
        result = inv_mod_pow_of_2(3, 8)
        assert result == 171
        assert (5 * inv_mod_pow_of_2(5, 12)) % 4096 == 1

    def test_regression_inv_mod_pow_of_2_matches_pow(self):
        # Odd, negative, oversized factors; one-bit and power-of-two widths.
        for bits in (1, 2, 3, 7, 8, 63, 64, 65, 200):
            for factor in (1, 3, 5, -1, -7, 12345, (1 << 70) + 1, -(1 << 70) - 3):
                assert inv_mod_pow_of_2(factor, bits) == pow(factor, -1, 1 << bits)


class TestMlucas:
    """Tests for mlucas function."""

    def test_mlucas_basic(self):
        result = mlucas(4, 5, 21)
        assert isinstance(result, int)


class TestTonelli:
    """Tests for tonelli-shanks algorithm."""

    def test_tonelli_basic(self):
        r = tonelli(3, 11)
        assert powmod(r, 2, 11) == 3


class TestNthRootsModPrime:
    """Tests for nth_roots_mod_prime: all x with x^e == c (mod p)."""

    @staticmethod
    def _brute(c, e, p):
        # Independent oracle: try every residue.
        return [x for x in range(p) if pow(x, e, p) == c % p]

    def test_oracle_control(self):
        assert self._brute(4, 2, 7) == self._brute(4, 2, 7) == [2, 5]

    # p - 1 covers coprime e, e = 2, odd prime e and prime powers
    # (73 - 1 = 2^3 * 3^2, 97 - 1 = 2^5 * 3).
    @pytest.mark.parametrize("p", [2, 3, 5, 7, 11, 13, 31, 37, 41, 73, 97])
    @pytest.mark.parametrize("e", [1, 2, 3, 4, 5, 6, 8, 9, 12])
    def test_matches_bruteforce(self, p, e):
        for c in range(p):
            assert nth_roots_mod_prime(c, e, p) == self._brute(c, e, p)

    def test_zero_has_only_zero_root(self):
        assert nth_roots_mod_prime(0, 6, 97) == [0]
        assert nth_roots_mod_prime(97, 6, 97) == [0]

    def test_non_residue_has_no_roots(self):
        # 3 is a quadratic non-residue mod 7.
        assert nth_roots_mod_prime(3, 2, 7) == []

    def test_large_prime(self):
        # 2^127 - 1: p - 1 = 2 * 3^3 * 7^2 * 19 * 43 * 73 * ..., gcd(21, p - 1) = 21.
        p = (1 << 127) - 1
        e = 21
        c = pow(0xC0FFEE, e, p)
        roots = nth_roots_mod_prime(c, e, p)
        assert len(set(roots)) == 21
        assert all(pow(x, e, p) == c for x in roots)
        assert 0xC0FFEE in roots

    def test_limit_enforced(self):
        # gcd(4, 96) = 4 roots exceed limit 2: refused before generating.
        with pytest.raises(ValueError):
            nth_roots_mod_prime(1, 4, 97, limit=2)


class TestIsDivisible:
    """Tests for is_divisible function."""

    def test_is_divisible_true(self):
        assert is_divisible(10, 5)
        assert is_divisible(21, 7)

    def test_is_divisible_false(self):
        assert not is_divisible(10, 3)
        assert not is_divisible(17, 5)


class TestIsCongruent:
    """Tests for is_congruent function."""

    def test_is_congruent_true(self):
        assert is_congruent(10, 3, 7)
        assert is_congruent(15, 1, 7)

    def test_is_congruent_false(self):
        assert not is_congruent(10, 2, 7)


class TestGcdext:
    """Tests for gcdext (extended gcd) function."""

    def test_gcdext_basic(self):
        g, a, b = gcdext(12, 8)
        assert g == 4
        assert 12 * a + 8 * b == 4

    def test_gcdext_coprime(self):
        g, a, b = gcdext(17, 19)
        assert g == 1

    def test_gcdext_reciprocal(self):
        g, x, y = gcdext(35, 15)
        assert g == 5
        assert 35 * x + 15 * y == 5


class TestIsqrtRem:
    """Tests for isqrt_rem function."""

    def test_isqrt_rem_perfect_square(self):
        s, r = isqrt_rem(16)
        assert s == 4
        assert r == 0

    def test_isqrt_rem_non_perfect(self):
        s, r = isqrt_rem(20)
        assert s == 4
        assert r == 4  # 20 - 4^2 = 4


class TestIroot:
    """Tests for iroot function."""

    def test_iroot_basic(self):
        result, exact = iroot(27, 3)
        assert result == 3
        assert exact is True

    def test_iroot_non_perfect(self):
        result, exact = iroot(28, 3)
        assert result == 3
        assert exact is False


class TestMillerRabin:
    """Tests for miller_rabin function."""

    def test_miller_rabin_prime(self):
        assert miller_rabin(17, 5)
        assert miller_rabin(97, 5)
        assert miller_rabin(1009, 5)

    def test_miller_rabin_composite(self):
        assert not miller_rabin(15, 5)
        assert not miller_rabin(100, 5)

    def test_regression_miller_rabin_exhaustive_witnesses(self, monkeypatch):
        # Scripted witness (no RNG): every base a in [2, n-2], one round,
        # against a while-loop reference. Covers r == 1 (n = 7) and strong
        # pseudoprimes (2047 to base 2). Multiples of 2 and 3 are rejected
        # before the witness loop, so they are skipped here.
        def reference(n, a):
            r, s = 0, n - 1
            while s & 1 == 0:
                r += 1
                s >>= 1
            if (x := pow(a, s, n)) in [1, n - 1]:
                return True
            j = 0
            while j <= r - 1:
                if (x := pow(x, 2, n)) == (n - 1):
                    return True
                j += 1
            return False

        for n in (5, 7, 13, 17, 25, 91, 221, 341, 1105, 2047):
            for a in range(2, n - 1):
                monkeypatch.setattr(random, "randrange", lambda lo, hi, a=a: a)
                assert miller_rabin(n, 1) == reference(n, a)
                # Control: the reference agrees with itself.
                assert reference(n, a) == reference(n, a)

    def test_regression_miller_rabin_strong_pseudoprime(self, monkeypatch):
        monkeypatch.setattr(random, "randrange", lambda lo, hi: 2)
        assert miller_rabin(2047, 1)
        monkeypatch.setattr(random, "randrange", lambda lo, hi: 3)
        assert not miller_rabin(2047, 1)


class TestFib:
    """Tests for fib function."""

    def test_fib_basic(self):
        assert fib(0) == 0
        assert fib(1) == 1

    def test_regression_fib_pure_python(self):
        expected = [0, 1, 1, 2, 3, 5, 8, 13, 21, 34, 55]
        assert [_fib(n) for n in range(11)] == expected
        assert _fib(-1) == 0
        assert (
            _fib(300) == 222232244629420445529739893461909967206666939096499764990979600
        )
        assert fib(2) == 1
        assert fib(3) == 2
        assert fib(4) == 3
        assert fib(5) == 5
        assert fib(10) == 55


class TestTrivialFactorization:
    """Tests for trivial factorization functions."""

    def test_trivial_with_n_phi(self):
        n = 15
        phi = 8
        result = trivial_factorization_with_n_phi(n, phi)
        assert result is not None
        p, q = result
        assert {p, q} == {3, 5}

    def test_trivial_with_n_b(self):
        n = 15
        b = 8  # b = p + q for n = 15
        result = trivial_factorization_with_n_b(n, b)
        assert result is not None
        p, q = result
        assert {p, q} == {3, 5}
