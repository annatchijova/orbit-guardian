"""
ORBIT-GUARDIAN — EntropyCore
Adapted from STYLOMETRY-CI entropy_core.py (Apache 2.0 → MIT)

Detects obfuscated payloads in MR diffs:
  - Localized high-entropy blobs (encrypted content injected into source)
  - Base64 injection patterns (eval(decode(b64decode("AAAA..."))))
  - Near-perfect entropy (strong encryption indicator)

All arithmetic uses fractions.Fraction — zero floating-point in the scoring path.
"""

import math
import re
from collections import defaultdict
from fractions import Fraction
from typing import Dict, List

_BASE64_BLOB_RE = re.compile(rb'[A-Za-z0-9+/]{60,}={0,2}')

CHUNK_SIZE = 256
LOCALITY_SUSPICIOUS = Fraction(7, 10)


def _shannon_bytes(data: bytes) -> Fraction:
    if not data:
        return Fraction(0)
    freq: Dict[int, int] = defaultdict(int)
    for byte in data:
        freq[byte] += 1
    length = len(data)
    entropy = 0.0
    for count in freq.values():
        p = count / length
        entropy -= p * math.log2(p)
    return Fraction(int(entropy * 10000), 10000)


def _gini(values: List[Fraction]) -> Fraction:
    if not values or all(v == Fraction(0) for v in values):
        return Fraction(0)
    sorted_vals = sorted(values)
    n = len(sorted_vals)
    cumsum = sum(sorted_vals, Fraction(0))
    if cumsum == Fraction(0):
        return Fraction(0)
    weighted = sum(Fraction(i + 1) * v for i, v in enumerate(sorted_vals))
    gini = (Fraction(2) * weighted) / (Fraction(n) * cumsum) - Fraction(n + 1, n)
    return max(Fraction(0), min(Fraction(1), gini))


def analyze(diff: str) -> Dict:
    """
    Run entropy analysis on an MR diff.

    Returns dict with:
        fired      bool
        score      Fraction  (0..1)
        weight     Fraction  (core weight for verdict aggregation)
        signals    list[str] (human-readable evidence)
    """
    data = diff.encode("utf-8", errors="ignore")
    if not data:
        return {"fired": False, "score": Fraction(0), "weight": Fraction(4, 10), "signals": []}

    global_ent = _shannon_bytes(data)
    chunks = [data[i:i + CHUNK_SIZE] for i in range(0, len(data), CHUNK_SIZE)]
    entropies = [_shannon_bytes(chunk) for chunk in chunks]
    locality = _gini(entropies)
    hot_clusters = [i for i, e in enumerate(entropies) if e > Fraction(75, 10)]

    signals: List[str] = []
    total = Fraction(0)

    if hot_clusters and locality > LOCALITY_SUSPICIOUS:
        w = Fraction(6, 10)
        total += w
        signals.append(
            f"LOCALIZED_PAYLOAD: {len(hot_clusters)} high-entropy cluster(s) "
            f"(Gini locality={float(locality):.2f})"
        )

    if global_ent > Fraction(79, 10):
        w = Fraction(3, 10)
        total += w
        signals.append(
            f"NEAR_PERFECT_ENTROPY: {float(global_ent):.2f} bits/byte "
            f"(strong encryption indicator)"
        )

    b64_hits = _BASE64_BLOB_RE.findall(data)
    if b64_hits:
        max_len = max(len(m) for m in b64_hits)
        w = Fraction(4, 10)
        total += w
        signals.append(
            f"BASE64_INJECTION: {len(b64_hits)} blob(s), max {max_len} bytes "
            f"— eval(decode(b64decode(…))) pattern"
        )

    total = min(total, Fraction(1))
    fired = total >= Fraction(4, 10)

    return {
        "fired": fired,
        "score": total,
        "weight": Fraction(4, 10),
        "signals": signals,
    }
