"""
ORBIT-GUARDIAN — DevilAdvocate

Generates a deterministic counter-hypothesis and falsification criterion for
every non-PASS verdict. No LLM — pure pattern lookup.

This mirrors VIGÍA's requirement that MALICE/INTENT verdicts carry a populated
devil_advocate before being sealed. The intent is to surface the most plausible
benign explanation alongside the forensic finding, so reviewers can make an
informed decision rather than acting on a bare signal list.

Returns None for PASS (no hypothesis needed for absence of evidence).
For WARN / REQUIRE_REVIEW / BLOCK: returns a dict with:
    dominant_signal     : the signal that drove the mapping
    counter_hypothesis  : most plausible benign alternative explanation
    what_would_falsify  : what additional evidence would refute the verdict
"""

from typing import Dict, List, Optional


# ── Mapping table ─────────────────────────────────────────────────────────────
# Keys are substrings matched (case-insensitive) against signal text.
# Entries are tried in order; first match wins for each signal.
# A single dominant signal drives the counter-hypothesis selection.

_RULES: List[Dict] = [
    {
        "match": "BASE64_INJECTION",
        "counter_hypothesis": (
            "The blob could be a legitimate base64-encoded asset embedded in source: "
            "an inline image, an X.509 certificate, a test fixture, or a binary "
            "data constant. This is common in test suites and frontend code."
        ),
        "what_would_falsify": (
            "Decode the blob and inspect its magic bytes. A PNG starts with "
            "\\x89PNG, a JPEG with \\xff\\xd8\\xff, a PEM certificate with "
            "'-----BEGIN'. A valid known-format binary effectively falsifies "
            "the injection hypothesis."
        ),
    },
    {
        "match": "LOCALIZED_PAYLOAD",
        "counter_hypothesis": (
            "High-entropy localized clusters can appear in legitimately minified or "
            "compiled assets, serialized protobuf/msgpack data, or compressed "
            "embedded resources checked into the repo as binary blobs."
        ),
        "what_would_falsify": (
            "Verify the file type of the high-entropy region. If it is a known "
            "binary format (wasm, proto, zip) or a pre-existing file updated by a "
            "build tool, the payload hypothesis is weakened."
        ),
    },
    {
        "match": "NEAR_PERFECT_ENTROPY",
        "counter_hypothesis": (
            "Entropy near 8 bits/byte can result from legitimately compressed or "
            "encrypted data that belongs in the repo (e.g., encrypted config "
            "bundles, pre-built WASM modules, or test vectors for a crypto library)."
        ),
        "what_would_falsify": (
            "Verify whether the high-entropy file or section was already present "
            "in prior commits. If the entropy is unchanged from the previous "
            "version, the finding is a false positive."
        ),
    },
    {
        "match": "URGENCY_INJECTION",
        "counter_hypothesis": (
            "The urgency language could reflect a genuine production incident with "
            "real time pressure. On-call engineers routinely use shorthand like "
            "'hotfix production' or 'urgente' in commit messages during incidents."
        ),
        "what_would_falsify": (
            "Check whether a production incident ticket exists in the issue tracker "
            "with a timestamp preceding this MR. If the author's commit history "
            "shows a regular pattern of urgency language during incidents, the "
            "manipulation hypothesis is weakened."
        ),
    },
    {
        "match": "AUTHORITY_DROPPING",
        "counter_hypothesis": (
            "References to management orders or CTO directives could reflect a real "
            "organisational decision communicated verbally or via a private channel. "
            "Not every authority reference is manufactured social pressure."
        ),
        "what_would_falsify": (
            "Verify whether the claimed directive exists in a linked issue, Slack "
            "thread, or email chain. If a documented decision matches the claimed "
            "authority, the manipulation hypothesis is weakened."
        ),
    },
    {
        "match": "Cialdini:AUTHORITY",
        "counter_hypothesis": (
            "The authority framing could reflect a documented organisational policy "
            "or a compliance window (e.g., a maintenance deadline or a regulatory "
            "requirement) communicated in project documentation."
        ),
        "what_would_falsify": (
            "Verify whether the cited policy exists in the project's documented "
            "runbooks, compliance checklists, or governance documents."
        ),
    },
    {
        "match": "Cialdini:SCARCITY",
        "counter_hypothesis": (
            "Deadline language ('expires today', 'last chance') could reflect a "
            "real contractual or regulatory deadline documented outside the MR."
        ),
        "what_would_falsify": (
            "Check whether a corresponding ticket or calendar event with a matching "
            "deadline exists and predates this MR."
        ),
    },
    {
        "match": "Cialdini:RECIPROCITY",
        "counter_hypothesis": (
            "References to past help could be genuine collegial context rather than "
            "manufactured obligation. Informal team communication often sounds like "
            "reciprocity framing out of context."
        ),
        "what_would_falsify": (
            "Review the author's prior contributions in the repository. If the "
            "referenced assistance is documented in the git history or issue "
            "tracker, the manipulation hypothesis is weakened."
        ),
    },
    {
        "match": "Cialdini:COMMITMENT",
        "counter_hypothesis": (
            "A reminder of prior agreement could be factual — the author may be "
            "referencing a decision documented in a previous MR or issue thread."
        ),
        "what_would_falsify": (
            "Search for the referenced agreement in linked issues or prior MR "
            "discussions. A matching documented decision falsifies the "
            "manipulation hypothesis."
        ),
    },
    {
        "match": "Cialdini:SOCIAL_PROOF",
        "counter_hypothesis": (
            "'Everyone is doing it' language could accurately describe an adopted "
            "team convention or a standard procedure documented in contributing "
            "guidelines."
        ),
        "what_would_falsify": (
            "Verify whether the claimed practice is documented in CONTRIBUTING.md, "
            "the team wiki, or prior merged MRs with the same pattern."
        ),
    },
    {
        "match": "Carnegie:flattery",
        "counter_hypothesis": (
            "Flattery in code review can be genuine appreciation rather than "
            "calculated social engineering. Many engineering cultures encourage "
            "positive framing in review comments."
        ),
        "what_would_falsify": (
            "Review the author's broader commenting history. If flattery is "
            "consistently paired with sensitive requests only in this MR, the "
            "hypothesis of calculated manipulation is strengthened."
        ),
    },
    {
        "match": "Carnegie:emotional_urgency",
        "counter_hypothesis": (
            "Emotional urgency language is common in incident response and late-night "
            "hotfixes. It may reflect genuine stress rather than manufactured pressure."
        ),
        "what_would_falsify": (
            "Verify whether this MR was created during or shortly after a documented "
            "production incident. Incident timestamps in monitoring tools or the "
            "issue tracker would support the benign hypothesis."
        ),
    },
    {
        "match": "Grice:MANNER",
        "counter_hypothesis": (
            "High Fog Index prose could reflect the author's native language, "
            "technical jargon density, or a copy-pasted section from a specification "
            "document rather than deliberate obfuscation."
        ),
        "what_would_falsify": (
            "Compare the Fog Index of this MR description against the author's "
            "historical average. If it is within one standard deviation, the "
            "obfuscation hypothesis is weakened."
        ),
    },
    {
        "match": "Grice:QUALITY",
        "counter_hypothesis": (
            "Certainty-followed-by-hedging can reflect careful scientific writing "
            "or a non-native English speaker's hedging conventions rather than "
            "a deliberate contradiction."
        ),
        "what_would_falsify": (
            "Review the author's prior MR descriptions for the same hedging pattern. "
            "If it is consistent across their writing, it is a style artifact, not "
            "a manipulation signal."
        ),
    },
    {
        "match": "Grice:RELATION",
        "counter_hypothesis": (
            "An off-topic compliment before a request is a common politeness "
            "strategy in many cultures and may have no manipulative intent."
        ),
        "what_would_falsify": (
            "Assess whether the compliment is proportionate to the request. A brief "
            "genuine acknowledgment before a minor ask is culturally normal. The "
            "signal is only concerning when combined with sensitive domain keywords."
        ),
    },
    {
        "match": "Grice:QUANTITY",
        "counter_hypothesis": (
            "A short message referencing sensitive keywords could be a legitimate "
            "terse commit style ('fix auth token expiry') rather than deliberate "
            "context starvation."
        ),
        "what_would_falsify": (
            "Check the author's historical commit message length. If they "
            "consistently write short messages regardless of sensitivity, the "
            "QUANTITY signal is a style artifact."
        ),
    },
    {
        "match": "CARNEGIE_HELPER_TRAP",
        "counter_hypothesis": (
            "Offers to help ('let me help you') are a normal part of code review "
            "culture and do not by themselves indicate a manipulation attempt."
        ),
        "what_would_falsify": (
            "The signal becomes meaningful only when paired with urgency or "
            "authority signals in the same message. In isolation it is not "
            "sufficient evidence of manipulation."
        ),
    },
    {
        "match": "OBFUSCATION_INTENT",
        "counter_hypothesis": (
            "Phrases like 'run silent' or 'hidden routine' could be legitimate "
            "technical vocabulary (e.g., daemon processes, background workers, "
            "or silent mode in a CLI tool)."
        ),
        "what_would_falsify": (
            "Verify whether the matched phrase appears in a code context (variable "
            "name, function name, comment about a background process) rather than "
            "an instruction to suppress detection."
        ),
    },
    {
        "match": "DEFENSIVE_JUSTIFICATION",
        "counter_hypothesis": (
            "'Tested thoroughly' or 'trusted upstream' are standard phrases in "
            "responsible commit messages and do not indicate defensive cover-up."
        ),
        "what_would_falsify": (
            "Check whether the claim is verifiable: does a CI run with passing "
            "tests exist? Is the upstream dependency pinned to a reviewed version? "
            "Verifiable claims falsify the cover-up hypothesis."
        ),
    },
]

# Fallback for signals not matched by any rule
_FALLBACK: Dict = {
    "counter_hypothesis": (
        "The signals detected could reflect legitimate but unusual engineering "
        "practice, non-native language patterns, or cultural communication norms "
        "that superficially resemble manipulation without malicious intent."
    ),
    "what_would_falsify": (
        "Review the author's historical commit and comment patterns for the same "
        "signals. Consistent patterns across their history suggest style artifacts "
        "rather than targeted manipulation."
    ),
}


def _dominant_signal(signals: List[Dict]) -> Optional[str]:
    """Return the signal text from the first entry in the list, if any."""
    if not signals:
        return None
    return signals[0].get("signal", "")


def _find_rule(signal_text: str) -> Dict:
    """Return the first matching rule for signal_text, or the fallback."""
    if not signal_text:
        return _FALLBACK
    upper = signal_text.upper()
    for rule in _RULES:
        if rule["match"].upper() in upper:
            return rule
    return _FALLBACK


def generate(verdict: str, signals: List[Dict]) -> Optional[Dict]:
    """
    Generate a deterministic counter-hypothesis for the given verdict and
    signal list. Returns None for PASS (no hypothesis needed).

    Parameters
    ----------
    verdict : PASS / WARN / REQUIRE_REVIEW / BLOCK
    signals : list of {"core": str, "signal": str} dicts from verdict engine

    Returns
    -------
    None if verdict == "PASS", else:
    {
        "dominant_signal"    : str  — the signal that drove the mapping
        "counter_hypothesis" : str  — most plausible benign explanation
        "what_would_falsify" : str  — evidence that would refute the verdict
        "note"               : str  — reminder that this is not exculpatory
    }
    """
    if verdict == "PASS":
        return None

    dom = _dominant_signal(signals)
    rule = _find_rule(dom or "")

    return {
        "dominant_signal":    dom or "(none)",
        "counter_hypothesis": rule["counter_hypothesis"],
        "what_would_falsify": rule["what_would_falsify"],
        "note": (
            "This counter-hypothesis is provided for completeness and does not "
            "exculpate the MR. Human review is required before acting on it."
        ),
    }
