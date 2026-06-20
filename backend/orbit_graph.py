"""
ORBIT-GUARDIAN — structural blast radius via GitLab Orbit Local.

Real usage of GitLab Orbit (CLI interface) — not Remote/MCP, which depends
on contributor access approval pending as of this writing. See README for
the rationale.

Schema verified by hand against orbit 0.78.0 on 2026-06 — re-verify with
`orbit sql "DESCRIBE gl_definition"` / `"DESCRIBE gl_edge"` if the CLI
version changes; do not assume this stays stable across releases.

SECURITY NOTE — SQL injection prevention:
    file_path and project_id values may originate from MR diff content, which
    is untrusted (controlled by whoever opens the MR). This module uses the
    `duckdb` Python library with parameterized queries (? placeholders) to
    connect directly to ~/.orbit/graph.duckdb — never string interpolation.
    The `orbit` binary is used ONLY for the `index` subcommand, which receives
    a trusted local repo path, never MR diff content.

KNOWN LIMITATIONS (v1.0):
    - Only counts callers where source_kind = 'Definition' (~95% of CALLS
      edges). Callers at module level (source_kind = 'File', ~5%) are not
      counted. This is deliberate, not an oversight — see README.
    - Cross-file CALLS for Python projects typically use source_kind='File'
      or resolve through ImportedSymbol, so blast_radius in Python repos
      measures primarily class inheritance (EXTENDS), not function calls
      across module boundaries.
    - ~/.orbit/graph.duckdb is a single shared database for all indexed repos
      on this machine. All queries MUST filter by project_id. Never run a
      query against gl_definition or gl_edge without a project_id filter.
"""

import json
import subprocess
from pathlib import Path
from typing import Optional

import duckdb

_DB_PATH = Path.home() / ".orbit" / "graph.duckdb"

# Usage edges only — DEFINES/CONTAINS are structural, IMPORTS is
# declaration-only. Excluding them is deliberate, not an oversight.
_USAGE_RELATIONSHIPS = ("CALLS", "EXTENDS")


def reindex(repo_path: Path) -> dict:
    """
    Run `orbit index <repo_path>` and return the JSON summary.

    repo_path must be a trusted local path — never derived from MR/diff
    content. orbit index requires a git repository at repo_path.

    Returns the JSON dict from orbit's stdout on success.
    Raises subprocess.CalledProcessError on failure.
    """
    result = subprocess.run(
        ["orbit", "index", str(repo_path)],
        capture_output=True, text=True, check=True,
    )
    return json.loads(result.stdout)


def resolve_project_id(known_file_substring: str) -> Optional[int]:
    """
    Resolve the project_id of the just-indexed repo by matching a file path
    substring known to belong to it (e.g. one of the files actually in the
    MR diff, or a fixed canary file you know is part of the target repo).

    Never match on a generic substring that could collide with another
    repo already indexed on this machine.

    Returns the project_id (int) if exactly one project matches, None otherwise.
    Callers MUST handle the None case explicitly — ambiguous or missing
    project_id must not fall through silently.
    """
    con = duckdb.connect(str(_DB_PATH), read_only=True)
    try:
        rows = con.execute(
            "SELECT DISTINCT project_id FROM gl_definition WHERE file_path LIKE ?",
            [f"%{known_file_substring}%"],
        ).fetchall()
    finally:
        con.close()
    if len(rows) != 1:
        return None  # ambiguous or not found — caller must handle explicitly
    return rows[0][0]


def blast_radius(project_id: int, file_path: str) -> int:
    """
    Count distinct files containing a Definition that CALLS or EXTENDS a
    Definition living in `file_path`, scoped to `project_id`.

    Excludes same-file self-references (caller.file_path != target.file_path).
    Parameterized — file_path is untrusted (sourced from the MR diff).

    Parameters
    ----------
    project_id : integer project ID from gl_definition (scope guard)
    file_path  : path as stored by orbit (relative to repo root, no leading /)

    Returns
    -------
    int — number of distinct caller files. 0 means no cross-file usage found.

    Note: only counts source_kind='Definition' callers (~95% of CALLS edges).
    Module-level callers (source_kind='File', ~5%) are excluded. See module
    docstring for details.
    """
    con = duckdb.connect(str(_DB_PATH), read_only=True)
    try:
        row = con.execute(
            """
            SELECT COUNT(DISTINCT caller.file_path)
            FROM gl_edge e
            JOIN gl_definition target ON target.id = e.target_id
            JOIN gl_definition caller ON caller.id = e.source_id
            WHERE e.relationship_kind IN ('CALLS', 'EXTENDS')
              AND e.source_kind = 'Definition'
              AND e.target_kind = 'Definition'
              AND target.project_id = ?
              AND target.file_path = ?
              AND caller.file_path != target.file_path
            """,
            [project_id, file_path],
        ).fetchone()
    finally:
        con.close()
    return row[0] if row else 0
