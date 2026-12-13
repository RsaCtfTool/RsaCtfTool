#!/usr/bin/env python3
"""Toy demos of partial-key-recovery ideas from De Micheli & Heninger (2020).
Pure Python 3, no dependencies. Tiny parameters, for learning only.

  1. Branch & prune  (Sec 4.3.1) - factor N from random known bits of p and q
  2. Pollard kangaroo (Sec 6.3.1) - DH exponent with known MSBs
  3. Hidden Number Problem (Sec 5.2.1) - ECDSA key from biased nonces (LLL)
  4. RsaCtfTool integration - Wiener's attack (Sec 4.2.8/4.2.9 territory),
     via github.com/RsaCtfTool/RsaCtfTool, auto-cloned/installed on first run.
     Its Coppersmith-based attacks (the ones matching Sec 4.2 directly) need
     a local Sage install and are not used here.
"""
import os
import random
import subprocess
import sys
from fractions import Fraction

# ---------------------------------------------------------------- RsaCtfTool integration
RSACTFTOOL_URL = "https://github.com/RsaCtfTool/RsaCtfTool.git"
RSACTFTOOL_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "RsaCtfTool")

def ensure_rsactftool():
    """Clone & pip-install RsaCtfTool (editable) on first run, then import it.
    Only its pure-Python attacks are usable here: the Coppersmith-based ones
    (partial_p, lattice, boneh_durfee, short_pad, stereotyped_message...) need
    a local Sage install and are skipped."""
    try:
        from RsaCtfTool.lib.algos import wiener  # noqa: F401
        return True
    except ImportError:
        pass

    if not os.path.isdir(RSACTFTOOL_DIR):
        print(f"[setup] cloning RsaCtfTool into {RSACTFTOOL_DIR} ...")
        subprocess.run(["git", "clone", "--depth", "1", RSACTFTOOL_URL, RSACTFTOOL_DIR], check=True)

    print("[setup] installing RsaCtfTool (pip install -e . , plus its requirements) ...")
    subprocess.run([sys.executable, "-m", "pip", "install", "-q", "--break-system-packages",
                     "-r", os.path.join(RSACTFTOOL_DIR, "requirements.txt")], check=True)
    subprocess.run([sys.executable, "-m", "pip", "install", "-q", "--break-system-packages",
                     "-e", RSACTFTOOL_DIR], check=True)

    try:
        from RsaCtfTool.lib.algos import wiener  # noqa: F401
        return True
    except ImportError as exc:
        print(f"[setup] could not import RsaCtfTool after install: {exc}")
        return False

# ---------------------------------------------------------------- 1
def branch_and_prune(N, p_pat, q_pat):
    """Patterns are MSB-first strings of '0'/'1'/'?'. Returns (p, q) list."""
    L = len(p_pat)
    pp, qp = p_pat[::-1], q_pat[::-1]          # index 0 = LSB
    sols, nodes = [], 0

    def opts(pat, i):
        return [int(pat[i])] if pat[i] != '?' else [0, 1]

    def rec(i, p, q):
        nonlocal nodes
        nodes += 1
        if i == L:
            if p * q == N:
                sols.append((p, q))
            return
        for pb in opts(pp, i):
            for qb in opts(qp, i):
                P, Q = p | (pb << i), q | (qb << i)
                if (P * Q - N) % (1 << (i + 1)) == 0:   # prune
                    rec(i + 1, P, Q)

    rec(0, 0, 0)
    return sols, nodes

def demo_branch_prune():
    print("== 1. Branch and prune ==")
    N = 899                                   # 29 * 31
    p_pat, q_pat = "?1?11", "1?1?1"
    sols, nodes = branch_and_prune(N, p_pat, q_pat)
    print(f"N={N}  p={p_pat}  q={q_pat}")
    print(f"visited {nodes} nodes -> solutions: {sols}\n")

# ---------------------------------------------------------------- 2
def kangaroo(g, A, p, lo, w, jumps=(1, 3, 7, 10, 20, 45, 100, 230)):
    """Find a in [lo, lo+w) with g^a = A mod p (Pollard's kangaroo)."""
    f = lambda y: jumps[y % len(jumps)]
    steps = int(4 * w ** 0.5) + 10
    # tame kangaroo from the middle; remember its trail
    x, y = lo + w // 2, pow(g, lo + w // 2, p)
    trail = {y: x}
    for _ in range(steps):
        j = f(y); x += j; y = y * pow(g, j, p) % p
        trail[y] = x
    # wild kangaroo from A, offset tracked in d
    d, y = 0, A
    for _ in range(steps * 4):
        if y in trail:
            a = trail[y] - d
            if pow(g, a, p) == A:
                return a
        j = f(y); d += j; y = y * pow(g, j, p) % p
    return None

def demo_kangaroo():
    print("== 2. Pollard kangaroo ==")
    p, g, A = 0xfef3, 3, 0xa163
    m, ell = 0x1400, 8
    a = kangaroo(g, A, p, m, 1 << ell)
    print(f"p={p:#x} g={g} A={A:#x}; MSBs known: a in [{m:#x}, {m + (1<<ell):#x})")
    print(f"recovered a = {a:#x}; g^a == A: {pow(g, a, p) == A}\n")

# ---------------------------------------------------------------- 3
def lll(B, delta=Fraction(3, 4)):
    """Textbook LLL on integer rows (exact arithmetic, fine for dim <~ 12)."""
    B = [list(map(int, r)) for r in B]
    n = len(B)
    dot = lambda u, v: sum(a * b for a, b in zip(u, v))

    def gso():
        Bs, mu = [], [[Fraction(0)] * n for _ in range(n)]
        for i in range(n):
            v = [Fraction(x) for x in B[i]]
            for j in range(i):
                mu[i][j] = dot(B[i], Bs[j]) / dot(Bs[j], Bs[j])
                v = [a - mu[i][j] * b for a, b in zip(v, Bs[j])]
            Bs.append(v)
        return Bs, mu

    Bs, mu = gso()
    k = 1
    while k < n:
        for j in range(k - 1, -1, -1):
            q = round(mu[k][j])
            if q:
                B[k] = [a - q * b for a, b in zip(B[k], B[j])]
                Bs, mu = gso()
        if dot(Bs[k], Bs[k]) >= (delta - mu[k][k - 1] ** 2) * dot(Bs[k - 1], Bs[k - 1]):
            k += 1
        else:
            B[k], B[k - 1] = B[k - 1], B[k]
            Bs, mu = gso()
            k = max(k - 1, 1)
    return B

# Curve y^2 = x^3 + 3 over F_P, generator G=(1,2) of prime order n (paper's params)
P = 0xffffffffffffd21f
n = 0xfffffffefa23f437
G = (1, 2)

def ec_add(A, B):
    if A is None: return B
    if B is None: return A
    if A[0] == B[0] and (A[1] + B[1]) % P == 0: return None
    if A == B: l = 3 * A[0] ** 2 * pow(2 * A[1], -1, P) % P
    else:      l = (B[1] - A[1]) * pow(B[0] - A[0], -1, P) % P
    x = (l * l - A[0] - B[0]) % P
    return (x, (l * (A[0] - x) - A[1]) % P)

def ec_mul(k, Pt):
    R = None
    while k:
        if k & 1: R = ec_add(R, Pt)
        Pt = ec_add(Pt, Pt); k >>= 1
    return R

def demo_hnp(m=5, leak_bits=40):
    print("== 3. ECDSA + biased nonces (Hidden Number Problem) ==")
    assert ec_mul(n, G) is None            # sanity: order of G
    rnd = random.Random(1)
    d = rnd.randrange(1, n)
    pub = ec_mul(d, G)
    K = 1 << (64 - leak_bits)              # top `leak_bits` bits of each nonce are 0
    sigs = []
    while len(sigs) < m:
        k = rnd.randrange(1, K); h = rnd.randrange(n)
        r = ec_mul(k, G)[0] % n
        s = pow(k, -1, n) * (h + d * r) % n
        if r and s: sigs.append((r, s, h))
    print(f"{m} signatures, top {leak_bits} of 64 nonce bits known to be 0 (K=2^{64-leak_bits})")

    # k_i + t_i*k_m + u_i = 0 (mod n), eliminating d
    rm, sm, hm = sigs[-1]; rmi = pow(rm, -1, n)
    t, u = [], []
    for r, s, h in sigs[:-1]:
        si = pow(s, -1, n)
        t.append(-si * r * rmi * sm % n)
        u.append(-si * (h - r * rmi * hm) % n)
    dim = m + 1
    B = [[n if i == j else 0 for j in range(dim)] for i in range(m - 1)]
    B.append(t + [1, 0])
    B.append(u + [0, K])
    for row in lll(B):
        if abs(row[-1]) == K:
            km = abs(row[-2]) if row[-1] == K else abs(row[-2])
            for cand in (row[-2], -row[-2]):
                dd = rmi * (cand * sm - hm) % n
                if ec_mul(dd, G) == pub:
                    print(f"recovered d = {dd:#x}\ntrue d      = {d:#x}\nmatch: {dd == d}\n")
                    return
    print("lattice reduction did not expose the key (try more signatures)\n")

# ---------------------------------------------------------------- 4
def demo_rsactftool_wiener():
    """Use RsaCtfTool's library code (not our own math) to recover a key.
    Relates to Sec 4.2.8/4.2.9: once d is small/exposed enough, the key falls
    completely -- this is the practical CTF-tool version of that threshold."""
    print("== 4. RsaCtfTool: Wiener's attack on a weak private exponent ==")
    if not ensure_rsactftool():
        print("RsaCtfTool unavailable (no network / install failed) - skipping.\n")
        return
    from sympy import nextprime
    from RsaCtfTool.lib.algos import wiener

    rnd = random.Random(42)
    bits = 512
    p = nextprime(rnd.getrandbits(bits))
    q = nextprime(rnd.getrandbits(bits))
    N, phi = p * q, (p - 1) * (q - 1)

    # Deliberately pick a small d (Wiener's bound: d < N^0.25 / 3, roughly)
    d = nextprime(2 ** (N.bit_length() // 4 - 5))
    e = pow(d, -1, phi)
    print(f"N is {N.bit_length()} bits; chosen |d| = {d.bit_length()} bits (small/vulnerable)")

    pq = wiener(N, e, progress=False)
    ok = pq is not None and set(pq) == {p, q}
    print(f"RsaCtfTool recovered p,q: {ok}")
    if ok:
        d_rec = pow(e, -1, (p - 1) * (q - 1))
        print(f"recovered d matches: {d_rec == d}\n")

if __name__ == "__main__":
    demo_branch_prune()
    demo_kangaroo()
    demo_hnp()
    demo_rsactftool_wiener()
