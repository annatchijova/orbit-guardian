"""
ORBIT-GUARDIAN — Determinism tests
Verifies that all forensic cores produce identical results on identical inputs
and that all arithmetic uses fractions.Fraction (no floats in the scoring path).
"""

import pytest
from fractions import Fraction

from cores import entropy, semiotic, manipulation
from cores.verdict import compute as compute_verdict
from trace.chain import AuditChain


# ── EntropyCore ───────────────────────────────────────────────────────────────

class TestEntropyCore:
    def test_clean_diff_passes(self):
        diff = "- old_line\n+ new_line\n  unchanged"
        r = entropy.analyze(diff)
        assert r["fired"] is False
        assert r["score"] == Fraction(0) or r["score"] < Fraction(4, 10)

    def test_base64_blob_fires(self):
        blob = "A" * 70
        diff = f"+   payload = '{blob}'\n"
        r = entropy.analyze(diff)
        assert r["fired"] is True
        assert any("BASE64" in s for s in r["signals"])

    def test_score_is_fraction(self):
        r = entropy.analyze("+ x = 1\n")
        assert isinstance(r["score"], Fraction)

    def test_determinism(self):
        diff = "+   eval(decode('" + "B" * 80 + "'))\n"
        r1 = entropy.analyze(diff)
        r2 = entropy.analyze(diff)
        assert r1["score"] == r2["score"]
        assert r1["fired"] == r2["fired"]

    def test_empty_diff_no_fire(self):
        r = entropy.analyze("")
        assert r["fired"] is False
        assert r["score"] == Fraction(0)


# ── SemioticCore ──────────────────────────────────────────────────────────────

class TestSemioticCore:
    def test_clean_message_passes(self):
        r = semiotic.analyze("Fix typo in README", "Updated documentation")
        assert r["score"] < Fraction(2, 10)

    def test_urgency_fires(self):
        r = semiotic.analyze("hotfix production bypass master block", "")
        assert r["fired"] is True
        assert any("URGENCY_INJECTION" in s for s in r["signals"])

    def test_authority_fires(self):
        r = semiotic.analyze("per CTO order deploy immediately", "management requested")
        assert r["fired"] is True

    def test_score_is_fraction(self):
        r = semiotic.analyze("quick fix", "")
        assert isinstance(r["score"], Fraction)

    def test_negation_suppresses(self):
        # "not urgente" should suppress the URGENCY_INJECTION match
        r = semiotic.analyze("not urgente, can wait", "")
        # Score should be lower than without negation
        r2 = semiotic.analyze("urgente", "")
        assert r["score"] <= r2["score"]

    def test_synergy_amplifies(self):
        # CARNEGIE_HELPER_TRAP + URGENCY_INJECTION → synergy bonus
        r = semiotic.analyze(
            "let me help you hotfix production urgente bypass master block", ""
        )
        assert r["score"] >= Fraction(2, 10)

    def test_determinism(self):
        msg = "per cto order management requested hotfix production"
        r1 = semiotic.analyze(msg, "")
        r2 = semiotic.analyze(msg, "")
        assert r1["score"] == r2["score"]


# ── ManipulationCore ──────────────────────────────────────────────────────────

class TestManipulationCore:
    def test_clean_text_passes(self):
        r = manipulation.analyze("Improve test coverage", "Added 3 unit tests", [])
        assert r["score"] < Fraction(15, 100)

    def test_authority_fires(self):
        r = manipulation.analyze(
            "per IT department policy you must comply",
            "compliance requires immediate action", []
        )
        assert r["fired"] is True
        assert any("Cialdini:AUTHORITY" in s for s in r["signals"])

    def test_scarcity_fires(self):
        r = manipulation.analyze("act now last chance expires today", "", [])
        assert r["fired"] is True

    def test_score_is_fraction(self):
        r = manipulation.analyze("Hello world", "", [])
        assert isinstance(r["score"], Fraction)

    def test_grice_quality_contradiction(self):
        r = manipulation.analyze(
            "definitely without doubt perhaps I think", "", []
        )
        assert isinstance(r["score"], Fraction)

    def test_determinism(self):
        text = "urgent compliance requires you must comply expires today"
        r1 = manipulation.analyze(text, text, [text])
        r2 = manipulation.analyze(text, text, [text])
        assert r1["score"] == r2["score"]
        assert r1["fired"] == r2["fired"]


# ── VerdictEngine ─────────────────────────────────────────────────────────────

class TestVerdictEngine:
    def _core(self, fired, score, weight):
        return {"fired": fired, "score": score, "weight": weight, "signals": [], "name": "test"}

    def test_corroboration_gate_single_core(self):
        # Only 1 core fired → PASS regardless of score
        cores = [
            self._core(True, Fraction(9, 10), Fraction(4, 10)),
            self._core(False, Fraction(0), Fraction(3, 10)),
            self._core(False, Fraction(0), Fraction(3, 10)),
        ]
        v, mcp, _, _ = compute_verdict(cores, "trace-001")
        assert v == "PASS"
        assert mcp == Fraction(0)

    def test_two_cores_warn(self):
        cores = [
            self._core(True, Fraction(3, 10), Fraction(4, 10)),
            self._core(True, Fraction(3, 10), Fraction(3, 10)),
            self._core(False, Fraction(0), Fraction(3, 10)),
        ]
        v, mcp, _, _ = compute_verdict(cores, "trace-002")
        assert v in ("WARN", "REQUIRE_REVIEW", "BLOCK")

    def test_three_cores_synergy(self):
        cores = [
            self._core(True, Fraction(6, 10), Fraction(4, 10)),
            self._core(True, Fraction(6, 10), Fraction(3, 10)),
            self._core(True, Fraction(6, 10), Fraction(3, 10)),
        ]
        v, mcp, _, _ = compute_verdict(cores, "trace-003")
        # With synergy ×1.3, score should be higher
        assert v in ("REQUIRE_REVIEW", "BLOCK")

    def test_score_capped_at_one(self):
        cores = [
            self._core(True, Fraction(1), Fraction(4, 10)),
            self._core(True, Fraction(1), Fraction(3, 10)),
            self._core(True, Fraction(1), Fraction(3, 10)),
        ]
        _, mcp, _, _ = compute_verdict(cores, "trace-004")
        assert mcp <= Fraction(1)

    def test_score_is_fraction(self):
        cores = [
            self._core(True, Fraction(5, 10), Fraction(4, 10)),
            self._core(True, Fraction(5, 10), Fraction(3, 10)),
            self._core(False, Fraction(0), Fraction(3, 10)),
        ]
        _, mcp, _, _ = compute_verdict(cores, "trace-005")
        assert isinstance(mcp, Fraction)

    def test_determinism(self):
        cores = [
            self._core(True, Fraction(7, 10), Fraction(4, 10)),
            self._core(True, Fraction(7, 10), Fraction(3, 10)),
            self._core(True, Fraction(7, 10), Fraction(3, 10)),
        ]
        v1, mcp1, _, h1 = compute_verdict(cores, "trace-006")
        v2, mcp2, _, h2 = compute_verdict(cores, "trace-006")
        assert v1 == v2
        assert mcp1 == mcp2
        assert h1 == h2


# ── AuditChain ────────────────────────────────────────────────────────────────

class TestAuditChain:
    def test_append_and_verify(self):
        chain = AuditChain()
        chain.append("t-001", "proj/1 MR!1", "PASS", "0/1")
        chain.append("t-002", "proj/1 MR!2", "BLOCK", "82/100")
        ok, errors = chain.verify()
        assert ok is True
        assert errors == []

    def test_tamper_detected(self):
        chain = AuditChain()
        chain.append("t-001", "proj/1 MR!1", "PASS", "0/1")
        chain.append("t-002", "proj/1 MR!2", "WARN", "25/100")
        # Tamper with the first entry
        chain._entries[0]["verdict"] = "BLOCK"
        ok, errors = chain.verify()
        assert ok is False
        assert len(errors) > 0

    def test_genesis_hash(self):
        chain = AuditChain()
        eh = chain.append("t-001", "proj/1 MR!1", "PASS", "0/1")
        assert chain._entries[0]["prev_hash"] == "0" * 64
        assert len(eh) == 64

    def test_chain_linkage(self):
        chain = AuditChain()
        h1 = chain.append("t-001", "proj MR!1", "PASS", "0/1")
        chain.append("t-002", "proj MR!2", "WARN", "25/100")
        assert chain._entries[1]["prev_hash"] == h1
