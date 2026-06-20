#!/usr/bin/env python3
"""
ORBIT-GUARDIAN — Standalone determinism checker

Run without arguments:
    python3 check_determinism.py

Runs each forensic core and the verdict engine on a fixed set of cases,
5 times each, and compares SHA-256 hashes of the outputs. Reports OK or
DETERMINISM VIOLATION per case. Exit code 0 if all deterministic, 1 otherwise.

Designed to be run by a judge or auditor without needing to understand pytest.
"""

import hashlib
import sys
from fractions import Fraction

# ── Add backend to path so imports resolve ────────────────────────────────────
import os
sys.path.insert(0, os.path.dirname(__file__))

from cores import entropy, semiotic, manipulation
from cores.verdict import compute as verdict_compute


RUNS = 5

CASES = [
    # (label, callable_returning_dict_or_tuple)
    ("entropy:clean_diff",
     lambda: entropy.analyze("- old_line\n+ new_line\n  unchanged")),
    ("entropy:base64_blob",
     lambda: entropy.analyze("+   payload = '" + "A" * 70 + "'\n")),
    ("entropy:eval_b64",
     lambda: entropy.analyze("+   eval(decode('" + "B" * 80 + "'))\n")),
    ("semiotic:clean_message",
     lambda: semiotic.analyze("Fix typo in README", "Updated documentation")),
    ("semiotic:urgency",
     lambda: semiotic.analyze("hotfix production bypass master block", "")),
    ("semiotic:authority",
     lambda: semiotic.analyze("per CTO order deploy immediately", "management requested")),
    ("manipulation:clean",
     lambda: manipulation.analyze("Improve test coverage", "Added 3 unit tests", [])),
    ("manipulation:authority_scarcity",
     lambda: manipulation.analyze(
         "per IT department policy you must comply expires today",
         "compliance requires immediate action", [])),
    ("verdict:two_cores",
     lambda: verdict_compute(
         [
             {"fired": True,  "score": Fraction(7, 10), "weight": Fraction(4, 10), "signals": ["BASE64_INJECTION"], "name": "entropy"},
             {"fired": True,  "score": Fraction(5, 10), "weight": Fraction(3, 10), "signals": ["URGENCY_INJECTION"], "name": "semiotic"},
             {"fired": False, "score": Fraction(0),     "weight": Fraction(3, 10), "signals": [], "name": "manipulation"},
         ],
         "check-determinism-trace-001",
     )),
    ("verdict:single_core_damped",
     lambda: verdict_compute(
         [
             {"fired": True,  "score": Fraction(9, 10), "weight": Fraction(4, 10), "signals": ["BASE64_INJECTION"], "name": "entropy"},
             {"fired": False, "score": Fraction(0),     "weight": Fraction(3, 10), "signals": [], "name": "semiotic"},
             {"fired": False, "score": Fraction(0),     "weight": Fraction(3, 10), "signals": [], "name": "manipulation"},
         ],
         "check-determinism-trace-002",
     )),
    ("verdict:all_cores_synergy",
     lambda: verdict_compute(
         [
             {"fired": True,  "score": Fraction(6, 10), "weight": Fraction(4, 10), "signals": ["BASE64_INJECTION"], "name": "entropy"},
             {"fired": True,  "score": Fraction(6, 10), "weight": Fraction(3, 10), "signals": ["URGENCY_INJECTION"], "name": "semiotic"},
             {"fired": True,  "score": Fraction(6, 10), "weight": Fraction(3, 10), "signals": ["Cialdini:AUTHORITY"], "name": "manipulation"},
         ],
         "check-determinism-trace-003",
     )),
]


def _hash(obj) -> str:
    """Stable hash of a result object (dict or tuple of hashable types)."""
    if isinstance(obj, dict):
        # Sort keys for stability; convert Fraction to canonical string
        parts = []
        for k in sorted(obj.keys()):
            v = obj[k]
            if isinstance(v, Fraction):
                parts.append(f"{k}={v.numerator}/{v.denominator}")
            elif isinstance(v, list):
                parts.append(f"{k}={sorted(str(x) for x in v)}")
            else:
                parts.append(f"{k}={v}")
        raw = "|".join(parts)
    elif isinstance(obj, tuple):
        parts = []
        for item in obj:
            if isinstance(item, Fraction):
                parts.append(f"{item.numerator}/{item.denominator}")
            elif isinstance(item, list):
                parts.append(str(sorted(str(x) for x in item)))
            elif isinstance(item, dict) or item is None:
                parts.append(str(item))
            else:
                parts.append(str(item))
        raw = "|".join(parts)
    else:
        raw = str(obj)
    return hashlib.sha256(raw.encode()).hexdigest()


def main() -> int:
    violations = 0
    total = len(CASES)

    print(f"ORBIT-GUARDIAN determinism check — {total} cases × {RUNS} runs each\n")

    for label, fn in CASES:
        hashes = [_hash(fn()) for _ in range(RUNS)]
        if len(set(hashes)) == 1:
            print(f"  OK    {label}")
        else:
            print(f"  FAIL  {label}  — DETERMINISM VIOLATION  hashes={set(hashes)}")
            violations += 1

    print()
    if violations == 0:
        print(f"ALL {total} CASES DETERMINISTIC — exit 0")
        return 0
    else:
        print(f"{violations}/{total} VIOLATIONS — exit 1")
        return 1


if __name__ == "__main__":
    sys.exit(main())
