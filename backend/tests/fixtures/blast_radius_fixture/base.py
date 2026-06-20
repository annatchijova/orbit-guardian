"""
Fixture for blast_radius integration test.
BaseAnalyzer is defined here; two files in this fixture extend it.
Expected blast_radius(project_id, 'base.py') >= 1 (from impl_a.py and impl_b.py).
"""


class BaseAnalyzer:
    def analyze(self, text: str) -> dict:
        return {"score": 0, "fired": False}

    def _helper(self, x: int) -> int:
        return x * 2
