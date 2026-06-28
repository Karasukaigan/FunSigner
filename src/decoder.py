# Decode at/pos arrays back to text by extracting LSB parity, deinterleaving, and BCH decoding
from typing import List, Tuple

from .bch import decode as bch_decode, N as BCH_N
from .interleave import deinterleave
from .encoder import _build_chunk_bits

MAGIC = 0xA5A5


def _decode_bit(value: int) -> int:
    return value & 1


def _extract_from_payload(payload: List[int]) -> str:
    """Scan payload bits for MAGIC marker, validate checksum, return text if valid."""
    n = len(payload)
    magic_high = (MAGIC >> 8) & 0xFF
    magic_low = MAGIC & 0xFF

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
    """Try to decode a single chunk at given position. Returns text or ''."""
    segment = bits[start:start + chunk_size]
    deint = deinterleave(segment)

    v = 0
    for j in range(16):
        v = (v << 1) | deint[j]
    if v != MAGIC:
        return ""

    payload = []
    for i in range(0, len(deint), BCH_N):
        cw = deint[i:i + BCH_N]
        if len(cw) < BCH_N:
            break
        data_bits, _ = bch_decode(cw)
        payload += data_bits

    return _extract_from_payload(payload)


def _try_decode_array(arr: List[int]) -> str:
    """Decode text from a single array. Phase 1: aligned chunks. Phase 2: sliding window."""
    bits = [_decode_bit(v) for v in arr]
    n = len(bits)

    max_cw = min(20, n // BCH_N)

    # Phase 1: try every aligned chunk position for each candidate chunk_size
    # Covers unshifted data and exact-multiple head drops
    for n_cw in range(1, max_cw + 1):
        chunk_size = n_cw * BCH_N
        for pos in range(0, n - chunk_size + 1, chunk_size):
            result = _try_decode_chunk(bits, pos, chunk_size)
            if result:
                return result

    # Phase 2: sliding window within first chunk (handles shifted data from head deletion)
    for n_cw in range(1, max_cw + 1):
        chunk_size = n_cw * BCH_N
        max_start = min(chunk_size - 1, n - chunk_size)
        for start in range(1, max_start + 1):
            result = _try_decode_chunk(bits, start, chunk_size)
            if result:
                return result

    return ""


def decode_from_arrays(ats: List[int], poses: List[int]) -> str:
    """Try to decode signature from ats array first, fall back to poses."""
    result = _try_decode_array(ats)
    if result:
        return result
    return _try_decode_array(poses)


def decode_separate(ats: List[int], poses: List[int]) -> Tuple[str, str]:
    """Decode ats and poses independently, returning both results."""
    return _try_decode_array(ats), _try_decode_array(poses)


def count_chunks(arr: List[int]) -> int:
    """Count valid chunks at aligned positions after determining chunk_size from first decoded chunk."""
    decoded_text = _try_decode_array(arr)
    if not decoded_text:
        return 0

    text_bytes = decoded_text.encode("ascii", errors="replace")
    chunk_bits = _build_chunk_bits(text_bytes)
    chunk_size = len(chunk_bits)

    bits = [_decode_bit(v) for v in arr]
    n = len(bits)
    count = 0

    for chunk_start in range(0, n - chunk_size + 1, chunk_size):
        if _try_decode_chunk(bits, chunk_start, chunk_size):
            count += 1

    return count


def repair_array(source: List[int], target: List[int]) -> List[int]:
    """Repair target array bits using decoded signature from source array."""
    decoded_text = _try_decode_array(source)
    if not decoded_text:
        return target[:]

    text_bytes = decoded_text.encode("ascii", errors="replace")
    chunk_bits = _build_chunk_bits(text_bytes)
    chunk_size = len(chunk_bits)
    max_chunks = len(target) // chunk_size
    if max_chunks == 0:
        return target[:]

    from .interleave import interleave
    correct_bits = []
    for _ in range(max_chunks):
        correct_bits += interleave(chunk_bits)

    total = len(correct_bits)
    fixed = target[:]
    for i in range(total):
        target_bit = fixed[i] & 1
        if target_bit != correct_bits[i]:
            fixed[i] ^= 1

    return fixed
