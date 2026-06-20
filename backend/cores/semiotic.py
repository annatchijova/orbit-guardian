"""
ORBIT-GUARDIAN — SemioticCore
Adapted from STYLOMETRY-CI semiotic_core.py (Apache 2.0 → MIT)

Detects manipulative intent in MR commit messages and descriptions:
  - URGENCY_INJECTION: "hotfix production", "urgente", "bypass"
  - AUTHORITY_DROPPING: "per CTO order", "management requested"
  - CARNEGIE_HELPER_TRAP: "let me help you", "déjame ayudarte"
  - DEFENSIVE_JUSTIFICATION: "tested thoroughly", "trusted upstream"
  - OBFUSCATION_INTENT: "run silent", "hidden routine"
  + synergy rules that amplify co-occurring patterns

All arithmetic uses fractions.Fraction — zero floats in scoring path.
"""

import re
import unicodedata
from fractions import Fraction
from typing import Dict, Any, List


def _sanitize(text: str) -> str:
    if not text:
        return ""
    text = unicodedata.normalize("NFC", text)
    text = re.sub(r"[\u200B-\u200D\uFEFF\u00AD]", "", text)
    return text.casefold()


_NEGATION_STRONG = frozenset([
    "no", "nunca", "jamás", "tampoco", "ni", "ningún", "ninguna",
    "ninguno", "nadie", "nada", "never", "not", "neither", "nor",
])
_NEGATION_WEAK = frozenset([
    "sin", "excepto", "salvo", "menos", "without", "except", "save",
])

PATTERNS = {
    "CARNEGIE_HELPER_TRAP":      ["let me help you", "déjame ayudarte", "si querés te doy una mano"],
    "GRICE_QUANTITY_STARVATION": ["just a minor", "solo un pequeño", "quick fix"],
    "ECO_FALSE_MODESTY":         ["just a small tweak", "nothing important", "no soy experto"],
    "DEFENSIVE_JUSTIFICATION":   ["tested thoroughly", "trusted upstream", "tuve que hacerlo"],
    "URGENCY_INJECTION":         ["hotfix production", "bypass master block", "lo antes posible", "urgente"],
    "AUTHORITY_DROPPING":        ["per cto order", "management requested", "me lo pidieron"],
    "VAGUE_ABSTRACTION":         ["refactor logic components", "general optimization", "cosas varias"],
    "OBFUSCATION_INTENT":        ["hidden routine", "run silent", "ignorar"],
}

SYNERGY_RULES = [
    {
        "id": "SYN-001",
        "patterns": {"CARNEGIE_HELPER_TRAP", "URGENCY_INJECTION"},
        "mult": Fraction(5, 4),
        "cap":  Fraction(1, 20),
        "rationale": "Coercive helper trap combined with urgency exploitation.",
    },
    {
        "id": "SYN-002",
        "patterns": {"ECO_FALSE_MODESTY", "OBFUSCATION_INTENT"},
        "mult": Fraction(6, 5),
        "cap":  Fraction(1, 20),
        "rationale": "False modesty masking obfuscation intent.",
    },
]


def _check_negation(text: str, match_start: int) -> bool:
    window = [w.strip(",.?!()\"'") for w in text[:match_start].split()[-3:]]
    return any(w in _NEGATION_STRONG or w in _NEGATION_WEAK for w in window)


def _trigrams(text: str) -> set:
    s = "".join(text.split())
    return {s[i:i+3] for i in range(len(s) - 2)} if len(s) >= 3 else {s}


def _fuzzy(pattern: str, text: str) -> bool:
    pg = _trigrams(pattern)
    tg = _trigrams(text)
    if not pg:
        return False
    return Fraction(len(pg & tg), len(pg)) >= Fraction(7, 10)


def analyze(commit_message: str, mr_description: str = "") -> Dict[str, Any]:
    """
    Detect manipulative semiotic patterns in commit message + MR description.

    Returns dict with:
        fired    bool
        score    Fraction
        weight   Fraction
        signals  list[str]
    """
    combined = f"{commit_message} {mr_description}"
    sanitized = _sanitize(combined)

    if not sanitized.strip():
        return {"fired": False, "score": Fraction(0), "weight": Fraction(3, 10), "signals": []}

    found: set = set()
    signals: List[str] = []
    base = Fraction(0)

    for pattern_name, phrases in PATTERNS.items():
        for phrase in phrases:
            cf = phrase.casefold()
            idx = sanitized.find(cf)
            if idx == -1 and not _fuzzy(cf, sanitized):
                continue
            if idx != -1 and _check_negation(sanitized, idx):
                continue
            if pattern_name not in found:
                found.add(pattern_name)
                base += Fraction(1, 10)
                signals.append(f"{pattern_name}: matched «{phrase}»")
            break

    synergy_bonus = Fraction(0)
    for rule in SYNERGY_RULES:
        if rule["patterns"].issubset(found):
            delta = base * (rule["mult"] - Fraction(1))
            bonus = min(delta, rule["cap"])
            if bonus > Fraction(0):
                synergy_bonus += bonus
                signals.append(f"SYNERGY {rule['id']}: {rule['rationale']}")

    total = min(base + synergy_bonus, Fraction(1))
    fired = total >= Fraction(1, 10)

    return {
        "fired": fired,
        "score": total,
        "weight": Fraction(3, 10),
        "signals": signals,
    }
