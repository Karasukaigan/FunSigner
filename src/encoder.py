# Encode text into at/pos arrays via LSB parity steganography with BCH + interleave
from typing import List, Tuple

from .bch import encode as bch_encode, K as BCH_K, N as BCH_N
from .interleave import interleave

MAGIC = 0xA5A5  # marker to locate chunk start in decoder


def _build_chunk_bits(text_bytes: bytes) -> List[int]:
    """Build a BCH-encoded bit chunk: MAGIC(16) + length(16) + data + checksum(8) + padding."""
    length = len(text_bytes)
    checksum = 0
    for b in text_bytes:
        checksum ^= b

    payload = []
    for i in range(15, -1, -1):
        payload.append((MAGIC >> i) & 1)
    for i in range(15, -1, -1):
        payload.append((length >> i) & 1)
    for b in text_bytes:
        for i in range(7, -1, -1):
            payload.append((b >> i) & 1)
    for i in range(7, -1, -1):
        payload.append((checksum >> i) & 1)

    pad_len = (BCH_K - len(payload) % BCH_K) % BCH_K
    payload += [0] * pad_len

    return [
        b
        for i in range(0, len(payload), BCH_K)
        for b in bch_encode(payload[i:i + BCH_K])
    ]


def encode_to_arrays(
    text: str, ats: List[int], poses: List[int]
) -> Tuple[List[int], List[int]]:
    """Embed signature text into at/pos arrays by adjusting LSB parity of each element."""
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
        bitstream += interleave(chunk_bits)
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


def _adjust_to_parity(
    value: int,
    target_bit: int,
    min_val: int = 0,
    max_val: int | None = None,
) -> int:
    """Adjust value by +/-1 until its LSB matches target_bit, respecting bounds."""
    if (value >= min_val and
            (max_val is None or value <= max_val) and
            value % 2 == target_bit):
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
