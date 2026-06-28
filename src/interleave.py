# Block interleaver with column-wise read/write (DEPTH=16)
from typing import List

DEPTH = 16


def interleave(bits: List[int]) -> List[int]:
    """Column-wise interleave: write row-major, read column-major."""
    n = len(bits)
    cols = DEPTH
    rows = (n + cols - 1) // cols
    result = []
    for c in range(cols):
        for r in range(rows):
            idx = r * cols + c
            if idx < n:
                result.append(bits[idx])
    return result


def deinterleave(bits: List[int]) -> List[int]:
    """Reverse column-wise interleave back to original order."""
    n = len(bits)
    cols = DEPTH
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
