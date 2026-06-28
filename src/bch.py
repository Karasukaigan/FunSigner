from typing import List, Tuple

# BCH(127,106,3) forward error correction over GF(2^7)
M = 7   # GF(2^M)
N = 127 # codeword length (2^M - 1)
K = 106 # message length
T = 3   # error correction capability

_PRIM = 0x89

_exp = [0] * (N * 2)
_log = [0] * (N + 1)

x = 1
for i in range(N):
    _exp[i] = x
    _log[x] = i
    x <<= 1
    if x & (1 << M):
        x ^= _PRIM
    x &= N
for i in range(N, N * 2):
    _exp[i] = _exp[i - N]


def gf_mul(a: int, b: int) -> int:
    """Multiply two elements in GF(2^7)."""
    if a == 0 or b == 0:
        return 0
    return _exp[_log[a] + _log[b]]


def gf_inv(a: int) -> int:
    """Multiplicative inverse in GF(2^7)."""
    if a == 0:
        return 0
    return _exp[N - _log[a]]


def gf_pow(a: int, n: int) -> int:
    """Exponentiation in GF(2^7): a^n."""
    if a == 0:
        return 0
    if n == 0:
        return 1
    return _exp[(_log[a] * n) % N]


def _gf_poly_mul(p: List[int], q: List[int]) -> List[int]:
    res = [0] * (len(p) + len(q) - 1)
    for i, pi in enumerate(p):
        if pi == 0:
            continue
        for j, qj in enumerate(q):
            if qj == 0:
                continue
            res[i + j] ^= gf_mul(pi, qj)
    while res and res[-1] == 0:
        res.pop()
    return res


def _min_poly(alpha_pow: int) -> List[int]:
    conj = []
    cur = alpha_pow
    while cur not in conj:
        conj.append(cur)
        cur = (cur * 2) % N
    poly = [_exp[conj[0]], 1]
    for c in conj[1:]:
        poly = _gf_poly_mul(poly, [_exp[c], 1])
    return [min(c, 1) for c in poly]


def _bin_mul(p: List[int], q: List[int]) -> List[int]:
    res = [0] * (len(p) + len(q) - 1)
    for i, pi in enumerate(p):
        if pi == 0:
            continue
        for j, qj in enumerate(q):
            if qj == 0:
                continue
            res[i + j] ^= 1
    return res


_m1 = _min_poly(1)
_m3 = _min_poly(3)
_m5 = _min_poly(5)
_GENERATOR = _bin_mul(_bin_mul(_m1, _m3), _m5)


def encode(data: List[int]) -> List[int]:
    """Encode 106 data bits into a 127-bit BCH codeword."""
    gen_deg = len(_GENERATOR) - 1
    dividend = [0] * N
    for i in range(K):
        if data[i]:
            dividend[N - 1 - i] = 1
    for i in range(N - 1, gen_deg - 1, -1):
        if dividend[i]:
            for j in range(gen_deg + 1):
                dividend[i - gen_deg + j] ^= _GENERATOR[j]
    parity = [dividend[gen_deg - 1 - j] for j in range(gen_deg)]
    return data + parity


def _syndrome(cw: List[int]) -> List[int]:
    s = [0] * 6
    for i in range(6):
        ap = i + 1
        val = 0
        for j, rj in enumerate(cw):
            if rj:
                val ^= _exp[(ap * (N - 1 - j)) % N]
        s[i] = val
    return s


def _berlekamp_massey(s: List[int]) -> List[int]:
    sigma = [1]
    b = [1]
    L = 0
    m = 1

    for r in range(2 * T):
        d = s[r]
        for i in range(1, L + 1):
            if i < len(sigma):
                d ^= gf_mul(sigma[i], s[r - i])

        if d == 0:
            m += 1
        else:
            b_shifted = [0] * m + b
            max_len = max(len(sigma), len(b_shifted))
            sigma_p = sigma + [0] * (max_len - len(sigma))
            b_p = b_shifted + [0] * (max_len - len(b_shifted))
            t = [sigma_p[i] ^ gf_mul(d, b_p[i]) for i in range(max_len)]

            if 2 * L <= r:
                inv_d = gf_inv(d)
                b = [gf_mul(c, inv_d) for c in sigma]
                L = r + 1 - L
                m = 1
            else:
                m += 1

            sigma = t

    while sigma and sigma[-1] == 0:
        sigma.pop()
    return sigma


def _chien_search(sigma: List[int]) -> List[int]:
    errors = []
    for i in range(N):
        val = 0
        for j, c in enumerate(sigma):
            if c:
                val ^= gf_mul(c, gf_pow(_exp[i], j))
        if val == 0:
            errors.append((i - 1) % N)
    return errors


def decode(cw: List[int]) -> Tuple[List[int], int]:
    """Decode a 127-bit codeword, correct up to 3 errors. Returns (data_bits, errors_corrected)."""
    s = _syndrome(cw)
    if all(si == 0 for si in s):
        return cw[:K], 0

    sigma = _berlekamp_massey(s)

    if len(sigma) - 1 > T:
        return cw[:K], -1

    errors = _chien_search(sigma)

    if len(errors) != len(sigma) - 1:
        return cw[:K], -1

    fixed = cw[:]
    for pos in errors:
        fixed[pos] ^= 1

    return fixed[:K], len(errors)
