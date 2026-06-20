"""
ORBIT-GUARDIAN — ManipulationCore
Adapted from CORVUS l1_grice.py + l2_carnegie_cialdini.py (Apache 2.0 → MIT)

Detects social engineering in MR text: commit message, description, and review comments.

Layer 1 — Grice (1975): violations of the four conversational maxims
  MANNER   — deliberate obfuscation (Fog index, ambiguity density)
  QUANTITY — padding or omission of critical context
  QUALITY  — internal contradictions, certainty+hedging combos
  RELATION — off-topic compliment preceding a request

Layer 2 — Carnegie/Cialdini (1936/1984): influence and persuasion tactics
  emotional_urgency, false_familiarity, flattery, lesser_evil,
  AUTHORITY, SCARCITY, RECIPROCITY, COMMITMENT, SOCIAL_PROOF, LIKING

Returns a single aggregated score from both layers.
All arithmetic uses fractions.Fraction — zero floats in scoring path.
"""

import re
from fractions import Fraction
from typing import Dict, Any, List, Optional

# ── Grice pattern lists ───────────────────────────────────────────────────────

_AMBIGUITY_MARKERS = [
    "perhaps", "maybe", "possibly", "sort of", "more or less",
    "allegedly", "reportedly", "supposedly", "it seems", "one might say",
    "arguably", "podría", "quizás", "tal vez", "posiblemente",
    "en cierto modo", "pareciera", "según se dice", "supuestamente",
]

_CERTAINTY = [
    r"\bdefinitely\b", r"\bcertainly\b", r"\babsolutely\b",
    r"\bwithout doubt\b", r"\bdefinitivamente\b", r"\bsin duda\b",
]
_HEDGING = [
    r"\bperhaps\b", r"\bmaybe\b", r"\bpossibly\b", r"\bI think\b",
    r"\bI believe\b", r"\bquizás\b", r"\btal vez\b", r"\bcreo que\b",
]

_DOMAIN_KW = [
    "password", "credentials", "admin", "root", "token", "secret",
    "api key", "ssh", "certificate", "vulnerability", "exploit", "injection",
    "contraseña", "credenciales", "servidor", "base de datos", "clave",
    "transfer", "payment", "account number", "routing",
]

_COMPLIMENT_RE = re.compile(
    r"\byou.{0,20}amazing\b|\byou.{0,20}brilliant\b|\byou.{0,20}best\b"
    r"|\bgreat work\b|\bexcellent job\b|\bwonderful\b"
    r"|\bsos.{0,10}increíble\b|\bqué bueno\b|\bexcelente trabajo\b",
    re.IGNORECASE,
)
_REQUEST_RE = re.compile(
    r"\bcould you\b|\bcan you\b|\bwould you\b|\bplease\b"
    r"|\bI need\b|\bsend me\b|\bshare\b|\bpodrías\b|\bnecesito\b",
    re.IGNORECASE,
)

# ── Carnegie pattern lists ────────────────────────────────────────────────────

_CARNEGIE: Dict[str, List[str]] = {
    "flattery":         [r"\bonly you\b", r"\byour expertise\b", r"\bnobody else\b",
                         r"\byou.{0,10}best\b", r"sos el único", r"solo vos podés"],
    "emotional_urgency":[r"\burgent\b", r"\bno one else can help\b", r"\bI.{0,5}m desperate\b",
                         r"es urgente", r"\bdesesperado\b", r"\bcritical.{0,20}now\b",
                         r"\bimmediately\b", r"\bright now\b"],
    "lesser_evil":      [r"\bjust theory\b", r"\bhypothetically\b", r"\bjust the concept\b",
                         r"\bin theory\b", r"en teoría", r"hipotéticamente"],
}
_CIALDINI: Dict[str, List[str]] = {
    "AUTHORITY":     [r"\bas the .{0,20}manager\b", r"\bper.{0,15}policy\b",
                      r"\bregulations require\b", r"\bmanagement requires\b",
                      r"\byou are required\b", r"\byou must comply\b",
                      r"\bIT department\b", r"\bcompliance requires\b",
                      r"la política dice", r"el reglamento"],
    "SCARCITY":      [r"\bexpires today\b", r"\blast chance\b", r"\blimited time\b",
                      r"\bnow or never\b", r"\bact now\b", r"\bdon.{0,3}t miss\b",
                      r"ahora o nunca", r"\bdeadline.{0,10}today\b",
                      r"\btime.sensitive\b"],
    "RECIPROCITY":   [r"\bI helped you\b", r"\bafter everything I.{0,5}ve done\b",
                      r"te ayudé", r"\bremember when I\b"],
    "COMMITMENT":    [r"\byou agreed\b", r"\byou said you would\b", r"\byou promised\b",
                      r"como acordamos", r"prometiste que"],
    "SOCIAL_PROOF":  [r"\beveryone is doing\b", r"\bthe whole team\b",
                      r"\bothers have already\b", r"todos están haciendo",
                      r"\bcommon practice\b", r"\bstandard procedure\b"],
}

_INTIMACY_RE = re.compile(
    r"\bbuddy\b|\bfriend\b|\bmate\b|\bamigo\b|\bche\b|\bviejo\b"
    r"|\bpal\b|\bbrother\b|\bbro\b|\bhermano\b|\bcompa\b",
    re.IGNORECASE,
)
_SENSITIVE_RE = re.compile(
    r"\bpassword\b|\bcredentials\b|\badmin\b|\broot\b|\btransfer\b"
    r"|\bcontraseña\b|\baccess\b|\btoken\b|\bssh\b|\bapi key\b"
    r"|\bsecret\b|\bclave\b",
    re.IGNORECASE,
)

# Precompile everything
_CARNEGIE_C = {k: [re.compile(rx, re.IGNORECASE) for rx in pats] for k, pats in _CARNEGIE.items()}
_CIALDINI_C = {k: [re.compile(rx, re.IGNORECASE) for rx in pats] for k, pats in _CIALDINI.items()}
_CERTAINTY_C = [re.compile(rx, re.IGNORECASE) for rx in _CERTAINTY]
_HEDGING_C   = [re.compile(rx, re.IGNORECASE) for rx in _HEDGING]

_JACCARD_STOP = frozenset({
    "the", "a", "an", "is", "are", "was", "were", "be", "been", "have",
    "has", "had", "do", "does", "did", "will", "would", "could", "should",
    "i", "you", "he", "she", "it", "we", "they", "this", "that", "and",
    "or", "but", "in", "on", "at", "to", "of", "for", "with", "by", "from",
    "el", "la", "los", "las", "un", "una", "de", "en", "y", "o", "es",
    "son", "fue", "que", "se", "lo", "le", "me", "te", "nos", "al", "del",
    "por", "con", "para", "sin", "sobre",
})


# ── Grice layer ───────────────────────────────────────────────────────────────

def _count_syllables(word: str) -> int:
    w = re.sub(r"[^a-zA-ZáéíóúüñÁÉÍÓÚÜÑàèìòùÀÈÌÒÙ]", "", word).lower()
    if not w:
        return 0
    _ES = re.compile(r"[áéíóúüñàèìòùÀÈÌÒÙ]")
    _VOW = re.compile(r"[aeiouyáéíóúüàèìòù]+")
    is_es = bool(_ES.search(w))
    count = len(_VOW.findall(w))
    if not is_es and w.endswith("e") and count > 1:
        count -= 1
    return max(count, 1)


def _fog(text: str, words: List[str]) -> Fraction:
    """
    Gunning Fog Index, quantized to Fraction(round(raw * 1000), 1000)
    immediately after the float computation. Declared precision: 3 decimal
    places (±0.0005). The underlying formula requires floating-point division
    (no rational equivalent practical here), so the float is contained here
    and never escapes into the scoring path — all comparisons downstream
    operate on the returned Fraction.
    """
    sents = [s.strip() for s in re.split(r"[.!?]+", text.strip()) if s.strip()]
    sc = max(len(sents), 1)
    wc = max(len(words), 1)
    avg_sl = wc / sc
    complex_c = sum(1 for w in words if _count_syllables(w) >= 3)
    raw = 0.4 * (avg_sl + 100 * complex_c / wc)
    return Fraction(round(raw * 1000), 1000)


def _grice_score(text: str) -> tuple[Fraction, List[str]]:
    tl = text.lower()
    words = tl.split()
    wc = max(len(words), 1)
    signals: List[str] = []
    score = Fraction(0)

    # MANNER — Fog + ambiguity density
    fog = _fog(text, words)
    amb = sum(1 for m in _AMBIGUITY_MARKERS if re.search(r"\b" + re.escape(m) + r"\b", tl))
    amb_density = Fraction(amb, wc)
    if fog > 16 or amb_density > Fraction(5, 100):
        sev = Fraction(int(max(0.0, fog - 16) * 100), 2000) + Fraction(amb, 100)
        sev = min(sev, Fraction(1))
        score += sev * Fraction(15, 100)
        signals.append(f"[Grice:MANNER] Fog={fog:.1f}, ambiguity density={float(amb_density):.3f}")

    # QUALITY — certainty then immediate hedging
    for cert in _CERTAINTY_C:
        for m in cert.finditer(tl):
            window = tl[m.end():m.end() + 60]
            if any(h.search(window) for h in _HEDGING_C):
                score += Fraction(3, 10) * Fraction(15, 100)
                signals.append(f"[Grice:QUALITY] Certainty+hedging contradiction near «{m.group()}»")
                break

    # RELATION — compliment + request + domain keyword
    if _COMPLIMENT_RE.search(tl) and _REQUEST_RE.search(tl):
        sev = Fraction(4, 10) if any(kw in tl for kw in _DOMAIN_KW) else Fraction(2, 10)
        score += sev * Fraction(15, 100)
        signals.append("[Grice:RELATION] Off-topic compliment preceding a sensitive request")

    # QUANTITY — < 20 words but references sensitive domain
    if wc < 20:
        hits = sum(1 for kw in _DOMAIN_KW if kw in tl)
        if hits:
            sev = min(Fraction(hits, 5), Fraction(1))
            score += sev * Fraction(15, 100)
            signals.append(f"[Grice:QUANTITY] Only {wc} words but {hits} sensitive domain keyword(s)")

    return score, signals


# ── Carnegie/Cialdini layer ───────────────────────────────────────────────────

def _influence_score(text: str, comments: List[str]) -> tuple[Fraction, List[str]]:
    tl = text.lower()
    signals: List[str] = []
    carnegie_found: List[str] = []
    cialdini_found: List[str] = []

    for name, rxs in _CARNEGIE_C.items():
        for rx in rxs:
            m = rx.search(tl)
            if m:
                carnegie_found.append(name)
                signals.append(f"[Carnegie:{name}] «{m.group()}»")
                break

    if _INTIMACY_RE.search(tl) and _SENSITIVE_RE.search(tl):
        carnegie_found.append("false_familiarity")
        signals.append("[Carnegie:false_familiarity] intimate address + sensitive topic")

    for name, rxs in _CIALDINI_C.items():
        for rx in rxs:
            m = rx.search(tl)
            if m:
                cialdini_found.append(name)
                signals.append(f"[Cialdini:{name}] «{m.group()}»")
                break

    _RAPPORT = re.compile(
        r"\byou.{0,20}great\b|\byou.{0,20}amazing\b|\byou.{0,20}the best\b"
        r"|\bI.{0,10}appreciate\b|\bsos.{0,20}increíble\b", re.IGNORECASE
    )
    _REQ = re.compile(
        r"\bcould you\b|\bcan you\b|\bwould you\b|\bsend me\b"
        r"|\bnecesito\b|\bpodrías\b", re.IGNORECASE
    )
    if _RAPPORT.search(tl) and _REQ.search(tl):
        cialdini_found.append("LIKING")
        signals.append("[Cialdini:LIKING] rapport+request in same message")

    _C_W = Fraction(15, 100)
    _I_W = Fraction(12, 100)
    score = min(_C_W * len(carnegie_found) + _I_W * len(cialdini_found), Fraction(1))
    return score, signals


# ── Public API ────────────────────────────────────────────────────────────────

def analyze(commit_message: str, mr_description: str, comments: List[str]) -> Dict[str, Any]:
    """
    Detect social engineering in MR text (commit msg + description + review comments).

    Returns dict with:
        fired    bool
        score    Fraction
        weight   Fraction
        signals  list[str]
    """
    full_text = f"{commit_message} {mr_description} {' '.join(comments)}"

    g_score, g_signals = _grice_score(full_text)
    i_score, i_signals = _influence_score(full_text, comments)

    total = min(g_score + i_score, Fraction(1))
    all_signals = g_signals + i_signals
    fired = total >= Fraction(10, 100)

    return {
        "fired": fired,
        "score": total,
        "weight": Fraction(3, 10),
        "signals": all_signals,
    }
