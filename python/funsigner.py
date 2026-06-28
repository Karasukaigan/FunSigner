# Copyright (c) 2026 Feifanwu Technology
# SPDX-License-Identifier: MIT

"""Funscript JSON steganography signer/decrypter.

Single-file, zero-dependency module. Copy to any project and import.

Usage:
    import funsigner
    signed_json = funsigner.sign(json_text, "my signature")
    extracted = funsigner.decrypt(signed_json)
"""

import json
from typing import List, Tuple

__all__ = ["sign", "decrypt"]

# ── BCH(127,106,3) over GF(2^7) ──────────────────────────────────────────────

_M = 7
_N = 127
_K = 106
_T = 3
_PRIM = 0x89

_exp = [0] * (_N * 2)
_log = [0] * (_N + 1)

_x = 1
for _i in range(_N):
    _exp[_i] = _x
    _log[_x] = _i
    _x <<= 1
    if _x & (1 << _M):
        _x ^= _PRIM
    _x &= _N
for _i in range(_N, _N * 2):
    _exp[_i] = _exp[_i - _N]


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _exp[_log[a] + _log[b]]


def _gf_inv(a: int) -> int:
    if a == 0:
        return 0
    return _exp[_N - _log[a]]


def _gf_pow(a: int, n: int) -> int:
    if a == 0:
        return 0
    if n == 0:
        return 1
    return _exp[(_log[a] * n) % _N]


def _gf_poly_mul(p: List[int], q: List[int]) -> List[int]:
    res = [0] * (len(p) + len(q) - 1)
    for i, pi in enumerate(p):
        if pi == 0:
            continue
        for j, qj in enumerate(q):
            if qj == 0:
                continue
            res[i + j] ^= _gf_mul(pi, qj)
    while res and res[-1] == 0:
        res.pop()
    return res


def _min_poly(alpha_pow: int) -> List[int]:
    conj = []
    cur = alpha_pow
    while cur not in conj:
        conj.append(cur)
        cur = (cur * 2) % _N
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


def _bch_encode(data: List[int]) -> List[int]:
    gen_deg = len(_GENERATOR) - 1
    dividend = [0] * _N
    for i in range(_K):
        if data[i]:
            dividend[_N - 1 - i] = 1
    for i in range(_N - 1, gen_deg - 1, -1):
        if dividend[i]:
            for j in range(gen_deg + 1):
                dividend[i - gen_deg + j] ^= _GENERATOR[j]
    parity = [dividend[gen_deg - 1 - j] for j in range(gen_deg)]
    return data + parity


def _bch_syndrome(cw: List[int]) -> List[int]:
    s = [0] * 6
    for i in range(6):
        ap = i + 1
        val = 0
        for j, rj in enumerate(cw):
            if rj:
                val ^= _exp[(ap * (_N - 1 - j)) % _N]
        s[i] = val
    return s


def _berlekamp_massey(s: List[int]) -> List[int]:
    sigma = [1]
    b = [1]
    L = 0
    m = 1
    for r in range(2 * _T):
        d = s[r]
        for i in range(1, L + 1):
            if i < len(sigma):
                d ^= _gf_mul(sigma[i], s[r - i])
        if d == 0:
            m += 1
        else:
            b_shifted = [0] * m + b
            max_len = max(len(sigma), len(b_shifted))
            sigma_p = sigma + [0] * (max_len - len(sigma))
            b_p = b_shifted + [0] * (max_len - len(b_shifted))
            t = [sigma_p[i] ^ _gf_mul(d, b_p[i]) for i in range(max_len)]
            if 2 * L <= r:
                inv_d = _gf_inv(d)
                b = [_gf_mul(c, inv_d) for c in sigma]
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
    for i in range(_N):
        val = 0
        for j, c in enumerate(sigma):
            if c:
                val ^= _gf_mul(c, _gf_pow(_exp[i], j))
        if val == 0:
            errors.append((i - 1) % _N)
    return errors


def _bch_decode(cw: List[int]) -> Tuple[List[int], int]:
    s = _bch_syndrome(cw)
    if all(si == 0 for si in s):
        return cw[:_K], 0
    sigma = _berlekamp_massey(s)
    if len(sigma) - 1 > _T:
        return cw[:_K], -1
    errors = _chien_search(sigma)
    if len(errors) != len(sigma) - 1:
        return cw[:_K], -1
    fixed = cw[:]
    for pos in errors:
        fixed[pos] ^= 1
    return fixed[:_K], len(errors)


# ── Block interleaver (DEPTH=16) ─────────────────────────────────────────────

_DEPTH = 16


def _interleave(bits: List[int]) -> List[int]:
    n = len(bits)
    cols = _DEPTH
    rows = (n + cols - 1) // cols
    result = []
    for c in range(cols):
        for r in range(rows):
            idx = r * cols + c
            if idx < n:
                result.append(bits[idx])
    return result


def _deinterleave(bits: List[int]) -> List[int]:
    n = len(bits)
    cols = _DEPTH
    rows = (n + cols - 1) // cols
    result = [0] * n
    idx = 0
    for c in range(cols):
        for r in range(rows):
            pos = r * cols + c
            if pos < n:
                result[pos] = bits[idx]
                idx += 1
    return result


# ── Encoder ──────────────────────────────────────────────────────────────────

_MAGIC = 0xA5A5


def _build_chunk_bits(text_bytes: bytes) -> List[int]:
    length = len(text_bytes)
    checksum = 0
    for b in text_bytes:
        checksum ^= b

    payload = []
    for i in range(15, -1, -1):
        payload.append((_MAGIC >> i) & 1)
    for i in range(15, -1, -1):
        payload.append((length >> i) & 1)
    for b in text_bytes:
        for i in range(7, -1, -1):
            payload.append((b >> i) & 1)
    for i in range(7, -1, -1):
        payload.append((checksum >> i) & 1)

    pad_len = (_K - len(payload) % _K) % _K
    payload += [0] * pad_len

    return [
        _b
        for i in range(0, len(payload), _K)
        for _b in _bch_encode(payload[i:i + _K])
    ]


def _adjust_to_parity(
    value: int,
    target_bit: int,
    min_val: int = 0,
    max_val: int | None = None,
) -> int:
    if (
        value >= min_val
        and (max_val is None or value <= max_val)
        and value % 2 == target_bit
    ):
        return value

    limit = 10000
    for offset in range(1, limit):
        for sign in (-1, 1):
            candidate = value + sign * offset
            if candidate < min_val:
                continue
            if max_val is not None and candidate > max_val:
                continue
            if candidate % 2 == target_bit:
                return candidate

    raise ValueError(
        f"Cannot adjust value={value} to parity={target_bit} "
        f"within min={min_val}, max={max_val}"
    )


def _encode_to_arrays(
    text: str, ats: List[int], poses: List[int]
) -> Tuple[List[int], List[int]]:
    text_bytes = text.encode("ascii", errors="replace")
    chunk_bits = _build_chunk_bits(text_bytes)
    chunk_size = len(chunk_bits)

    n_elements = min(len(ats), len(poses))
    max_chunks = n_elements // chunk_size
    if max_chunks == 0:
        raise ValueError(
            f"arrays too short: need at least {chunk_size} elements per array, "
            f"got ats={len(ats)}, poses={len(poses)}"
        )

    used_bits = max_chunks * chunk_size
    pad = n_elements - used_bits

    bitstream = []
    for _ in range(max_chunks):
        bitstream += _interleave(chunk_bits)
    bitstream += [0] * pad

    ats_interleaved = bitstream
    poses_interleaved = bitstream

    encoded_ats = ats[:]
    encoded_poses = poses[:]
    prev_at = 0

    for i in range(n_elements):
        new_at = _adjust_to_parity(
            encoded_ats[i], ats_interleaved[i], min_val=prev_at, max_val=None
        )
        encoded_ats[i] = new_at
        prev_at = new_at

        new_pos = _adjust_to_parity(
            encoded_poses[i], poses_interleaved[i], min_val=0, max_val=100
        )
        encoded_poses[i] = new_pos

    return encoded_ats, encoded_poses


# ── Decoder ──────────────────────────────────────────────────────────────────


def _decode_bit(value: int) -> int:
    return value & 1


def _extract_from_payload(payload: List[int]) -> str:
    n = len(payload)
    magic_high = (_MAGIC >> 8) & 0xFF
    magic_low = _MAGIC & 0xFF

    for start in range(n - 15):
        match_byte0 = 0
        for j in range(8):
            match_byte0 = (match_byte0 << 1) | payload[start + j]
        match_byte1 = 0
        for j in range(8):
            match_byte1 = (match_byte1 << 1) | payload[start + 8 + j]

        if match_byte0 != magic_high or match_byte1 != magic_low:
            continue

        if start + 32 > n:
            continue

        length = 0
        for j in range(16):
            length = (length << 1) | payload[start + 16 + j]

        total = 32 + length * 8 + 8
        if start + total > n:
            continue

        data_bytes = bytearray()
        data_start = start + 32
        for j in range(length):
            byte = 0
            for k in range(8):
                byte = (byte << 1) | payload[data_start + j * 8 + k]
            data_bytes.append(byte)

        stored_checksum = 0
        cs_start = data_start + length * 8
        for k in range(8):
            stored_checksum = (stored_checksum << 1) | payload[cs_start + k]

        calculated = 0
        for b in data_bytes:
            calculated ^= b

        if calculated != stored_checksum:
            continue

        return data_bytes.decode("ascii", errors="replace")

    return ""


def _try_decode_chunk(bits, start, chunk_size):
    segment = bits[start : start + chunk_size]
    deint = _deinterleave(segment)

    v = 0
    for j in range(16):
        v = (v << 1) | deint[j]
    if v != _MAGIC:
        return None

    payload = []
    for i in range(0, len(deint), _N):
        cw = deint[i : i + _N]
        if len(cw) < _N:
            break
        data_bits, _ = _bch_decode(cw)
        payload += data_bits

    return _extract_from_payload(payload)


def _try_decode_array(arr: List[int]) -> str:
    bits = [_decode_bit(v) for v in arr]
    n = len(bits)

    max_cw = min(20, n // _N)

    for n_cw in range(1, max_cw + 1):
        chunk_size = n_cw * _N
        for pos in range(0, n - chunk_size + 1, chunk_size):
            result = _try_decode_chunk(bits, pos, chunk_size)
            if result is not None:
                return result

    for n_cw in range(1, max_cw + 1):
        chunk_size = n_cw * _N
        max_start = min(chunk_size - 1, n - chunk_size)
        for start in range(1, max_start + 1):
            result = _try_decode_chunk(bits, start, chunk_size)
            if result is not None:
                return result

    return None


def _decode_from_arrays(ats: List[int], poses: List[int]) -> str | None:
    result = _try_decode_array(ats)
    if result is not None:
        return result
    return _try_decode_array(poses)


# ── Public API ───────────────────────────────────────────────────────────────


def sign(json_text: str, text: str) -> str:
    """Embed signature text into a JSON string by adjusting LSBs of actions.

    Args:
        json_text: A JSON string containing an ``actions`` array with ``at``
                   and ``pos`` numeric fields.
        text: The signature text to embed.

    Returns:
        A new JSON string with signed actions.

    Raises:
        ValueError: If the JSON is invalid, missing ``actions``, or arrays
                    are too short for the text.
    """
    data = json.loads(json_text)
    actions = data["actions"]
    ats = [a["at"] for a in actions]
    poses = [a["pos"] for a in actions]
    encoded_ats, encoded_poses = _encode_to_arrays(text, ats, poses)
    for i, action in enumerate(actions):
        action["at"] = encoded_ats[i]
        action["pos"] = encoded_poses[i]
    return json.dumps(data, ensure_ascii=False, indent=2)


def decrypt(json_text: str) -> str | None:
    """Extract hidden signature text from a JSON string.

    Args:
        json_text: A JSON string with signed ``actions``.

    Returns:
        The extracted text, or ``None`` if no signature is found.
    """
    data = json.loads(json_text)
    actions = data["actions"]
    ats = [a["at"] for a in actions]
    poses = [a["pos"] for a in actions]
    return _decode_from_arrays(ats, poses)
