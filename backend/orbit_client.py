"""
ORBIT-GUARDIAN — GitLab API client
Fetches MR data and posts audit comments via the GitLab REST API.
Requires GITLAB_TOKEN environment variable (read_api + write_notes scope).
"""

import os
import urllib.request
import urllib.error
import urllib.parse
import json
from typing import Dict, Any, List, Optional


_BASE = os.getenv("GITLAB_API_URL", "https://gitlab.com/api/v4")
_TOKEN = os.getenv("GITLAB_TOKEN", "")


def _headers() -> Dict[str, str]:
    return {
        "PRIVATE-TOKEN": _TOKEN,
        "Content-Type": "application/json",
    }


def _get(path: str) -> Any:
    url = f"{_BASE}{path}"
    req = urllib.request.Request(url, headers=_headers())
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.loads(r.read())


def _post(path: str, body: Dict) -> Any:
    url = f"{_BASE}{path}"
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=_headers(), method="POST")
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.loads(r.read())


def get_mr_changes(project_id: int, mr_iid: int) -> Dict[str, Any]:
    """Fetch MR diff changes from GitLab API."""
    enc = urllib.parse.quote(str(project_id), safe="")
    return _get(f"/projects/{enc}/merge_requests/{mr_iid}/changes")


def get_mr_notes(project_id: int, mr_iid: int) -> List[Dict]:
    """Fetch all discussion notes for an MR."""
    enc = urllib.parse.quote(str(project_id), safe="")
    return _get(f"/projects/{enc}/merge_requests/{mr_iid}/notes?per_page=100")


def get_project(project_id: int) -> Dict[str, Any]:
    """Fetch project metadata."""
    enc = urllib.parse.quote(str(project_id), safe="")
    return _get(f"/projects/{enc}")


def post_mr_comment(project_id: int, mr_iid: int, body: str) -> Dict:
    """Post a comment on an MR."""
    enc = urllib.parse.quote(str(project_id), safe="")
    return _post(
        f"/projects/{enc}/merge_requests/{mr_iid}/notes",
        {"body": body},
    )


def build_audit_request_from_gitlab(project_id: int, mr_iid: int) -> Dict[str, Any]:
    """
    Fetch MR data from GitLab and build an MRAuditRequest-compatible dict.
    Called by the Orbit skill when it cannot provide the full payload directly.
    """
    changes = get_mr_changes(project_id, mr_iid)
    notes   = get_mr_notes(project_id, mr_iid)

    # Aggregate diff from all changed files
    diffs = changes.get("changes", [])
    full_diff = "\n".join(d.get("diff", "") for d in diffs)

    # Collect human comments (exclude system notes)
    comments = [
        n["body"] for n in notes
        if not n.get("system", False) and n.get("body", "").strip()
    ]

    # First commit message from the MR
    mr = changes  # changes response includes MR metadata
    commit_message = mr.get("title", "")  # fallback; full commits need separate call

    author = mr.get("author", {})

    return {
        "mr_iid":          mr_iid,
        "project_id":      project_id,
        "project_path":    mr.get("web_url", "").replace("https://gitlab.com/", "").split("/-/")[0],
        "diff":            full_diff,
        "commit_message":  commit_message,
        "mr_title":        mr.get("title", ""),
        "mr_description":  mr.get("description", "") or "",
        "comments":        comments,
        "author_username": author.get("username", "unknown"),
        "author_email":    "",
        "target_branch":   mr.get("target_branch", "main"),
        "files_changed":   len(diffs),
        "lines_added":     sum(d.get("added_lines", 0) for d in diffs),
        "lines_deleted":   sum(d.get("removed_lines", 0) for d in diffs),
    }
