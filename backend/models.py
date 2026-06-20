"""
ORBIT-GUARDIAN — Pydantic models for the /audit API.
"""

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class MRAuditRequest(BaseModel):
    mr_iid:         int               = Field(..., description="MR internal ID within the project")
    project_id:     int               = Field(..., description="GitLab project numeric ID")
    project_path:   str               = Field(..., description="e.g. 'my-group/my-project'")
    diff:           str               = Field(..., description="Raw unified diff from the MR")
    commit_message: str               = Field(..., description="Commit message (or first commit if multiple)")
    mr_title:       str               = Field("", description="MR title")
    mr_description: str               = Field("", description="MR description body")
    comments:       List[str]         = Field(default_factory=list, description="Review comment texts")
    author_username: str              = Field(..., description="GitLab username of the MR author")
    author_email:   str               = Field("", description="Author email if available")
    target_branch:  str               = Field("main", description="Target branch for the MR")
    files_changed:  int               = Field(0)
    lines_added:    int               = Field(0)
    lines_deleted:  int               = Field(0)


class SignalDetail(BaseModel):
    core:   str
    signal: str


class MRAuditResponse(BaseModel):
    trace_id:    str
    mr_ref:      str
    verdict:     str              # PASS / WARN / REQUIRE_REVIEW / BLOCK
    mcp_score:   str              # Fraction as "p/q" string
    mcp_pct:     float            # float for convenience only — not used in decision path
    cores_fired: int
    total_cores: int
    signals:     List[SignalDetail]
    audit_hash:      str
    comment_md:      str
    chain_ok:        bool
    devil_advocate:  Optional[Dict[str, Any]] = None
