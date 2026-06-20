"""
ORBIT-GUARDIAN — Integration tests for orbit_graph.py

These tests use the real orbit CLI (orbit 0.78.0) and the real
~/.orbit/graph.duckdb database. They are NOT mocked.

The fixture at tests/fixtures/blast_radius_fixture/ is a small git repo with:
  - base.py     : defines BaseAnalyzer
  - impl_a.py   : class ImplA(BaseAnalyzer)  — EXTENDS cross-file
  - impl_b.py   : class ImplB(BaseAnalyzer)  — EXTENDS cross-file

Expected blast_radius('base.py') = 2  (ImplA and ImplB each extend it
  from a different file, producing 2 distinct caller files).

Skipped automatically if `orbit` CLI is not on PATH.
"""

import pytest
import shutil
from pathlib import Path

# Skip the whole module if orbit is not installed
pytest.importorskip("duckdb", reason="duckdb not installed — skipping orbit integration tests")
if shutil.which("orbit") is None:
    pytest.skip("orbit CLI not on PATH — skipping orbit integration tests", allow_module_level=True)

from orbit_graph import reindex, resolve_project_id, blast_radius

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "blast_radius_fixture"

# A file substring unique to the fixture (won't collide with other indexed repos).
# orbit stores paths relative to the fixture repo root (e.g. 'base.py', not
# 'blast_radius_fixture/base.py'). 'impl_a.py' is a name unique to this fixture
# across all currently indexed repos on this machine.
_CANARY = "impl_a.py"


def _ensure_fixture_git_repo() -> None:
    """
    orbit index requires a git repository. The fixture .git is not committed
    to the parent repo (to avoid nested-git-repo warnings). This function
    creates it on-demand if it doesn't already exist.
    """
    import subprocess as _sp
    git_dir = FIXTURE_PATH / ".git"
    if not git_dir.exists():
        _sp.run(["git", "init"], cwd=str(FIXTURE_PATH), check=True,
                capture_output=True)
        _sp.run(["git", "config", "user.email", "test@fixture"],
                cwd=str(FIXTURE_PATH), check=True, capture_output=True)
        _sp.run(["git", "config", "user.name", "Fixture"],
                cwd=str(FIXTURE_PATH), check=True, capture_output=True)
        _sp.run(["git", "add", "."], cwd=str(FIXTURE_PATH), check=True,
                capture_output=True)
        _sp.run(["git", "commit", "-m", "Initial fixture"],
                cwd=str(FIXTURE_PATH), check=True, capture_output=True)


@pytest.fixture(scope="module")
def fixture_project_id():
    """Index the fixture repo and return its project_id."""
    _ensure_fixture_git_repo()
    reindex(FIXTURE_PATH)
    pid = resolve_project_id(_CANARY)
    assert pid is not None, (
        f"resolve_project_id('{_CANARY}') returned None — "
        "fixture may not have been indexed or path mismatch in graph.duckdb"
    )
    return pid


class TestOrbitGraph:
    def test_reindex_returns_dict(self, fixture_project_id):
        """reindex() must return the JSON summary from orbit."""
        result = reindex(FIXTURE_PATH)
        assert isinstance(result, dict)
        assert result["graph"]["definitions"] > 0
        assert result["graph"]["files"] == 3

    def test_resolve_project_id_finds_fixture(self, fixture_project_id):
        """resolve_project_id must return exactly one project for a unique substring."""
        assert fixture_project_id is not None
        assert isinstance(fixture_project_id, int)

    def test_resolve_project_id_ambiguous_returns_none(self):
        """resolve_project_id must return None when the substring matches multiple projects."""
        # '.py' matches every Python file in every indexed repo — always ambiguous
        result = resolve_project_id(".py")
        assert result is None

    def test_blast_radius_base_py_equals_two(self, fixture_project_id):
        """
        BaseAnalyzer (base.py) is extended by both ImplA (impl_a.py) and ImplB
        (impl_b.py). Blast radius must be 2.

        This is the regression lock number — verified by hand against the
        orbit 0.78.0 graph on 2026-06. If it changes, re-verify the fixture.
        """
        br = blast_radius(fixture_project_id, "base.py")
        assert br == 2, (
            f"Expected blast_radius('base.py') == 2, got {br}. "
            "The fixture has two subclasses in separate files (impl_a.py, impl_b.py). "
            "If orbit schema changed, re-verify with DESCRIBE gl_definition."
        )

    def test_blast_radius_impl_files_are_zero(self, fixture_project_id):
        """
        impl_a.py and impl_b.py have no callers in other files — blast radius 0.
        """
        assert blast_radius(fixture_project_id, "impl_a.py") == 0
        assert blast_radius(fixture_project_id, "impl_b.py") == 0

    def test_blast_radius_unknown_file_returns_zero(self, fixture_project_id):
        """Non-existent file path returns 0, not an error."""
        result = blast_radius(fixture_project_id, "does_not_exist.py")
        assert result == 0

    def test_blast_radius_returns_int(self, fixture_project_id):
        """blast_radius must always return an int."""
        result = blast_radius(fixture_project_id, "base.py")
        assert isinstance(result, int)

    def test_project_id_isolation(self, fixture_project_id):
        """
        blast_radius scopes by project_id. Using a wrong (nonexistent) project_id
        must return 0, not data from another project in the shared database.
        """
        fake_pid = 999999999999
        result = blast_radius(fake_pid, "base.py")
        assert result == 0
