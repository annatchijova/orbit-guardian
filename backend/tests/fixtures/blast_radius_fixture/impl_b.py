"""
Fixture for blast_radius integration test.
ImplB also extends BaseAnalyzer — second cross-file EXTENDS edge.
"""

from base import BaseAnalyzer


class ImplB(BaseAnalyzer):
    def analyze(self, text: str) -> dict:
        return {"score": len(text), "fired": len(text) > 50}
