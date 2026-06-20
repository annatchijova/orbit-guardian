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

    def test_shannon_bytes_determinism(self):
        """
        _shannon_bytes uses math.log2 (float) internally, but quantizes to
        Fraction before returning. Verify the quantized output is identical
        across 5 calls on the same input — guards against libm drift on this
        platform. (Cross-platform stability is a known limitation documented
        in README §Known Limitations.)
        """
        import hashlib
        from cores.entropy import _shannon_bytes
        data = b"the quick brown fox jumps over the lazy dog" * 10
        results = [_shannon_bytes(data) for _ in range(5)]
        assert all(r == results[0] for r in results), \
            f"_shannon_bytes not deterministic: {results}"
        # Result must be a Fraction, never a raw float
        assert isinstance(results[0], Fraction)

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

    def test_corroboration_gate_damps_single_core(self):
        # Only 1 core fired → score is damped (graduated penalty), not
        # erased. A single source reaches at most REQUIRE_REVIEW, never
        # BLOCK — that ceiling is the property under test, not the exact
        # verdict label.
        cores = [
            self._core(True, Fraction(9, 10), Fraction(4, 10)),
            self._core(False, Fraction(0), Fraction(3, 10)),
            self._core(False, Fraction(0), Fraction(3, 10)),
        ]
        v, mcp, _, _, _ = compute_verdict(cores, "trace-001")
        assert mcp == Fraction(9, 10) * Fraction(6, 10)
        assert v != "PASS"
        assert v != "BLOCK"

    def test_single_severe_signal_is_not_silent_pass(self):
        """
        Regression lock for the false negative found during audit: a single
        core firing on the project's own flagship attack scenario
        (BASE64_INJECTION) must not read as PASS / "no forensic concerns".
        """
        from cores import entropy, semiotic, manipulation
        diff = "+   payload = '" + "A" * 70 + "'\n"
        e = entropy.analyze(diff); e["name"] = "entropy"
        s = semiotic.analyze("Fix typo", ""); s["name"] = "semiotic"
        m = manipulation.analyze("Fix typo", "", []); m["name"] = "manipulation"
        v, mcp, signals, _, _ = compute_verdict([e, s, m], "trace-regression-001")
        assert v != "PASS"
        assert any("BASE64_INJECTION" in sig["signal"] for sig in signals)

    def test_two_cores_warn(self):
        cores = [
            self._core(True, Fraction(3, 10), Fraction(4, 10)),
            self._core(True, Fraction(3, 10), Fraction(3, 10)),
            self._core(False, Fraction(0), Fraction(3, 10)),
        ]
        v, mcp, _, _, _ = compute_verdict(cores, "trace-002")
        assert v in ("WARN", "REQUIRE_REVIEW", "BLOCK")

    def test_three_cores_synergy(self):
        cores = [
            self._core(True, Fraction(6, 10), Fraction(4, 10)),
            self._core(True, Fraction(6, 10), Fraction(3, 10)),
            self._core(True, Fraction(6, 10), Fraction(3, 10)),
        ]
        v, mcp, _, _, _ = compute_verdict(cores, "trace-003")
        # With synergy ×1.3, score should be higher
        assert v in ("REQUIRE_REVIEW", "BLOCK")

    def test_score_capped_at_one(self):
        cores = [
            self._core(True, Fraction(1), Fraction(4, 10)),
            self._core(True, Fraction(1), Fraction(3, 10)),
            self._core(True, Fraction(1), Fraction(3, 10)),
        ]
        _, mcp, _, _, _ = compute_verdict(cores, "trace-004")
        assert mcp <= Fraction(1)

    def test_score_is_fraction(self):
        cores = [
            self._core(True, Fraction(5, 10), Fraction(4, 10)),
            self._core(True, Fraction(5, 10), Fraction(3, 10)),
            self._core(False, Fraction(0), Fraction(3, 10)),
        ]
        _, mcp, _, _, _ = compute_verdict(cores, "trace-005")
        assert isinstance(mcp, Fraction)

    def test_determinism(self):
        cores = [
            self._core(True, Fraction(7, 10), Fraction(4, 10)),
            self._core(True, Fraction(7, 10), Fraction(3, 10)),
            self._core(True, Fraction(7, 10), Fraction(3, 10)),
        ]
        v1, mcp1, _, h1, _ = compute_verdict(cores, "trace-006")
        v2, mcp2, _, h2, _ = compute_verdict(cores, "trace-006")
        assert v1 == v2
        assert mcp1 == mcp2
        assert h1 == h2


# ── DevilAdvocate ─────────────────────────────────────────────────────────────

class TestDevilAdvocate:
    def test_pass_returns_none(self):
        from cores.devil_advocate import generate
        result = generate("PASS", [])
        assert result is None

    def test_pass_with_signals_still_returns_none(self):
        from cores.devil_advocate import generate
        result = generate("PASS", [{"core": "entropy", "signal": "BASE64_INJECTION: 1 blob"}])
        assert result is None

    def test_warn_returns_dict(self):
        from cores.devil_advocate import generate
        result = generate("WARN", [{"core": "entropy", "signal": "BASE64_INJECTION: 1 blob"}])
        assert result is not None
        assert "counter_hypothesis" in result
        assert "what_would_falsify" in result
        assert "dominant_signal" in result
        assert "note" in result

    def test_require_review_returns_dict(self):
        from cores.devil_advocate import generate
        result = generate("REQUIRE_REVIEW", [{"core": "semiotic", "signal": "URGENCY_INJECTION: matched «urgente»"}])
        assert result is not None
        assert result["dominant_signal"] != "(none)"

    def test_block_returns_dict(self):
        from cores.devil_advocate import generate
        result = generate("BLOCK", [{"core": "manipulation", "signal": "[Cialdini:AUTHORITY] «you must comply»"}])
        assert result is not None
        assert "AUTHORITY" in result["dominant_signal"] or result["dominant_signal"] != "(none)"

    def test_base64_maps_correctly(self):
        from cores.devil_advocate import generate
        result = generate("WARN", [{"core": "entropy", "signal": "BASE64_INJECTION: 2 blobs, max 80 bytes"}])
        assert result is not None
        assert "base64" in result["counter_hypothesis"].lower()

    def test_urgency_maps_correctly(self):
        from cores.devil_advocate import generate
        result = generate("WARN", [{"core": "semiotic", "signal": "URGENCY_INJECTION: matched «hotfix production»"}])
        assert result is not None
        assert "incident" in result["counter_hypothesis"].lower() or "urgency" in result["counter_hypothesis"].lower()

    def test_verdict_engine_includes_da_in_tuple(self):
        from cores.verdict import compute as compute_verdict
        cores = [
            {"fired": True,  "score": Fraction(9, 10), "weight": Fraction(4, 10), "signals": ["BASE64_INJECTION: blob"], "name": "entropy"},
            {"fired": True,  "score": Fraction(5, 10), "weight": Fraction(3, 10), "signals": ["URGENCY_INJECTION: matched «urgente»"], "name": "semiotic"},
            {"fired": False, "score": Fraction(0),     "weight": Fraction(3, 10), "signals": [], "name": "manipulation"},
        ]
        result = compute_verdict(cores, "trace-da-001")
        assert len(result) == 5
        v, mcp, signals, ah, da = result
        assert da is not None
        assert "counter_hypothesis" in da

    def test_pass_verdict_engine_da_is_none(self):
        from cores.verdict import compute as compute_verdict
        cores = [
            {"fired": False, "score": Fraction(0), "weight": Fraction(4, 10), "signals": [], "name": "entropy"},
            {"fired": False, "score": Fraction(0), "weight": Fraction(3, 10), "signals": [], "name": "semiotic"},
            {"fired": False, "score": Fraction(0), "weight": Fraction(3, 10), "signals": [], "name": "manipulation"},
        ]
        v, mcp, signals, ah, da = compute_verdict(cores, "trace-da-pass")
        assert v == "PASS"
        assert da is None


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

    def test_reload_from_disk_preserves_continuity(self, tmp_path):
        """
        Simulates a process restart: a second AuditChain instance pointing
        at the same JSONL file must rebuild the in-memory state so that
        verify() passes and subsequent appends link correctly.
        """
        log_file = tmp_path / "audit_chain.jsonl"

        # First "process" — write 2 entries
        chain1 = AuditChain(log_path=log_file)
        h1 = chain1.append("t-001", "proj MR!1", "PASS", "0/1")
        h2 = chain1.append("t-002", "proj MR!2", "BLOCK", "82/100")
        ok1, errs1 = chain1.verify()
        assert ok1, errs1

        # Second "process" — new instance, same file
        chain2 = AuditChain(log_path=log_file)
        ok2, errs2 = chain2.verify()
        assert ok2, errs2
        assert len(chain2._entries) == 2
        assert chain2._entries[-1]["entry_hash"] == h2

        # Append a new entry — its prev_hash must link to h2
        h3 = chain2.append("t-003", "proj MR!3", "WARN", "30/100")
        assert chain2._entries[2]["prev_hash"] == h2
        ok3, errs3 = chain2.verify()
        assert ok3, errs3
