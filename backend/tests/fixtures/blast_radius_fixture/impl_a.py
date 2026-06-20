"""
Fixture for blast_radius integration test.
ImplA extends BaseAnalyzer — creates an EXTENDS edge cross-file.
"""

from base import BaseAnalyzer


class ImplA(BaseAnalyzer):
    def analyze(self, text: str) -> dict:
        base = self._helper(len(text))
        return {"score": base, "fired": base > 10}
