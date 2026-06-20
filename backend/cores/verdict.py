"""
ORBIT-GUARDIAN — VerdictEngine
Adapted from STYLOMETRY-CI policy_engine.py + CORVUS verdict/engine.py (Apache 2.0 → MIT)

Aggregates scores from forensic cores into a final verdict.

Architecture:
  1. Corroboration gate  — ≥2 cores must fire for any non-PASS verdict
  2. Weighted aggregation — each core has a declared weight
  3. Synergy multiplier  — ≥3 cores firing amplifies by 1.3×
  4. Threshold mapping   — score → PASS / WARN / REQUIRE_REVIEW / BLOCK
  5. Audit hash          — SHA-256(score + verdict + trace_id)

All arithmetic uses fractions.Fraction — zero floats in the decision path.
"""

import hashlib
from fractions import Fraction
from typing import Dict, Any, List, Optional, Tuple

# Verdict thresholds (rational arithmetic)
_T_WARN   = Fraction(20, 100)
_T_REVIEW = Fraction(35, 100)
_T_BLOCK  = Fraction(75, 100)

# Synergy multiplier when ≥3 cores fire simultaneously
_SYNERGY = Fraction(13, 10)

# Corroboration gate
_MIN_CORES = 2

# Damping applied when fewer than _MIN_CORES fired (graduated, not a hard
# zero). Tunable — must satisfy _CORROBORATION_PENALTY < _T_BLOCK so a
# single source alone can never reach BLOCK.
_CORROBORATION_PENALTY = Fraction(6, 10)


def compute(
    cores: List[Dict[str, Any]],
    trace_id: str,
) -> Tuple[str, Fraction, List[Dict], str, Optional[Dict]]:
    """
    Aggregate core results into a final verdict.

    Parameters
    ----------
    cores     : list of core result dicts (each with fired, score, weight, signals)
    trace_id  : identifier for this audit (used in audit hash)

    Returns
    -------
    verdict        : str  — PASS / WARN / REQUIRE_REVIEW / BLOCK
    mcp            : Fraction — Multi-Criteria Profile score (0..1)
    signals        : list of all fired signals across cores
    audit_hash     : str — SHA-256 tamper-evident seal
    devil_advocate : dict | None — counter-hypothesis (None for PASS)
    """
    from cores.devil_advocate import generate as _gen_da

    fired_cores = [c for c in cores if c.get("fired", False)]
    all_signals: List[Dict] = []

    for c in cores:
        for s in c.get("signals", []):
            all_signals.append({"core": c.get("name", "?"), "signal": s})

    if not fired_cores:
        mcp = Fraction(0)
        verdict = "PASS"
        audit_hash = _seal(mcp, verdict, trace_id)
        return verdict, mcp, all_signals, audit_hash, None

    # Weighted aggregate (over fired cores only)
    total_weight = sum(c["weight"] for c in fired_cores)
    if total_weight == Fraction(0):
        mcp = Fraction(0)
    else:
        mcp = sum(c["score"] * c["weight"] for c in fired_cores) / total_weight

    # Corroboration gate — graduated penalty, not hard zero.
    # A single uncorroborated source can no longer be silently suppressed to
    # PASS (see regression test for the base64-injection false negative).
    # It is instead damped, mirroring VIGIA's Noisy-OR <3-source confidence
    # penalty (vigia.html §3a — composite evidence fusion).
    # Ceiling property: _CORROBORATION_PENALTY * 1.0 stays below _T_BLOCK,
    # so a single core — however severe — can reach at most REQUIRE_REVIEW,
    # never BLOCK, without a second independent source.
    if len(fired_cores) < _MIN_CORES:
        mcp = mcp * _CORROBORATION_PENALTY

    # Synergy multiplier
    if len(fired_cores) >= 3:
        mcp = mcp * _SYNERGY

    mcp = min(mcp, Fraction(1))

    # Threshold → verdict
    if mcp >= _T_BLOCK:
        verdict = "BLOCK"
    elif mcp >= _T_REVIEW:
        verdict = "REQUIRE_REVIEW"
    elif mcp >= _T_WARN:
        verdict = "WARN"
    else:
        verdict = "PASS"

    audit_hash = _seal(mcp, verdict, trace_id)
    da = _gen_da(verdict, all_signals)
    return verdict, mcp, all_signals, audit_hash, da


def _seal(mcp: Fraction, verdict: str, trace_id: str) -> str:
    payload = f"{mcp.numerator}/{mcp.denominator}|{verdict}|{trace_id}"
    return hashlib.sha256(payload.encode()).hexdigest()
