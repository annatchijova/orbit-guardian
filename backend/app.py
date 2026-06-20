"""
ORBIT-GUARDIAN — FastAPI backend
Exposes POST /audit to the GitLab Orbit skill.

All forensic scoring is deterministic and uses fractions.Fraction exclusively.
No LLM or ML model is in the decision path — only pattern matching,
entropy analysis, and rational arithmetic.

Endpoints:
  POST /audit            Run full forensic audit on MR payload
  POST /audit/gitlab     Fetch MR from GitLab API then audit (convenience)
  GET  /explain/{trace}  Retrieve expanded breakdown for a past audit
  GET  /chain/verify     Verify tamper-evident audit chain integrity
  GET  /health           Liveness check
"""

import uuid
from fractions import Fraction
from pathlib import Path
from typing import Dict, Any

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from models import MRAuditRequest, MRAuditResponse, SignalDetail
from cores import entropy, semiotic, manipulation, verdict as verdict_engine
from trace.chain import AuditChain
from trace.narrator import comment_md, explain_md

app = FastAPI(
    title="ORBIT-GUARDIAN",
    description=(
        "Forensic MR audit for GitLab Orbit. "
        "Detects authorship anomalies, obfuscated payloads, and social engineering "
        "in merge requests using deterministic rational arithmetic."
    ),
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# In-memory audit chain (persisted to JSONL if AUDIT_LOG env var set)
import os
_log_path = Path(os.getenv("AUDIT_LOG", "audit_chain.jsonl"))
_chain = AuditChain(log_path=_log_path)

# In-memory store for explain lookups
_audit_store: Dict[str, Dict[str, Any]] = {}

TOTAL_CORES = 3


def _run_audit(req: MRAuditRequest) -> MRAuditResponse:
    trace_id = str(uuid.uuid4())
    mr_ref = f"{req.project_path} MR!{req.mr_iid}"

    # ── Run forensic cores ────────────────────────────────────────────────────
    e_result = entropy.analyze(req.diff)
    e_result["name"] = "entropy"

    s_result = semiotic.analyze(req.commit_message, req.mr_description)
    s_result["name"] = "semiotic"

    m_result = manipulation.analyze(
        req.commit_message,
        req.mr_description,
        req.comments,
    )
    m_result["name"] = "manipulation"

    cores = [e_result, s_result, m_result]

    # ── Verdict engine ────────────────────────────────────────────────────────
    v, mcp, all_signals, audit_hash = verdict_engine.compute(cores, trace_id)

    # ── Seal in chain ─────────────────────────────────────────────────────────
    entry_hash = _chain.append(
        trace_id=trace_id,
        mr_ref=mr_ref,
        verdict=v,
        mcp=f"{mcp.numerator}/{mcp.denominator}",
    )
    chain_ok, _ = _chain.verify()

    # ── Build MR comment markdown ─────────────────────────────────────────────
    cores_fired = sum(1 for c in cores if c.get("fired"))
    comment = comment_md(
        verdict=v,
        mcp=mcp,
        signals=all_signals,
        audit_hash=audit_hash,
        trace_id=trace_id,
        mr_ref=mr_ref,
        cores_fired=cores_fired,
        total_cores=TOTAL_CORES,
    )

    # ── Store for /explain lookups ────────────────────────────────────────────
    _audit_store[trace_id] = {
        "verdict": v, "mcp": mcp, "signals": all_signals,
        "audit_hash": audit_hash, "mr_ref": mr_ref,
        "cores_fired": cores_fired, "chain_ok": chain_ok,
    }

    return MRAuditResponse(
        trace_id=trace_id,
        mr_ref=mr_ref,
        verdict=v,
        mcp_score=f"{mcp.numerator}/{mcp.denominator}",
        mcp_pct=float(mcp),
        cores_fired=cores_fired,
        total_cores=TOTAL_CORES,
        signals=[SignalDetail(core=s["core"], signal=s["signal"]) for s in all_signals],
        audit_hash=audit_hash,
        comment_md=comment,
        chain_ok=chain_ok,
    )


@app.post("/audit", response_model=MRAuditResponse, summary="Run forensic audit on MR payload")
async def audit(req: MRAuditRequest) -> MRAuditResponse:
    """
    Run ORBIT-GUARDIAN forensic audit.
    Accepts full MR payload (diff, commit message, description, comments).
    Returns verdict, MCP score, forensic signals, and audit chain hash.
    """
    return _run_audit(req)


@app.post(
    "/audit/gitlab",
    response_model=MRAuditResponse,
    summary="Fetch MR from GitLab then audit",
)
async def audit_from_gitlab(project_id: int, mr_iid: int) -> MRAuditResponse:
    """
    Convenience endpoint: fetch MR data from GitLab API, then run audit.
    Requires GITLAB_TOKEN environment variable.
    """
    try:
        from orbit_client import build_audit_request_from_gitlab
        data = build_audit_request_from_gitlab(project_id, mr_iid)
        req = MRAuditRequest(**data)
        return _run_audit(req)
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"GitLab API error: {e}")


@app.get("/explain/{trace_id}", summary="Expanded forensic breakdown")
async def explain(trace_id: str) -> Dict[str, Any]:
    """
    Return expanded forensic breakdown for a past audit.
    Used by the /guardian explain slash command in MR comments.
    """
    record = _audit_store.get(trace_id)
    if not record:
        raise HTTPException(status_code=404, detail="Trace not found")

    md = explain_md(
        verdict=record["verdict"],
        mcp=record["mcp"],
        signals=record["signals"],
        audit_hash=record["audit_hash"],
        trace_id=trace_id,
        mr_ref=record["mr_ref"],
        cores_fired=record["cores_fired"],
        total_cores=TOTAL_CORES,
        chain_ok=record["chain_ok"],
    )
    return {"trace_id": trace_id, "explain_md": md, **record}


@app.get("/chain/verify", summary="Verify audit chain integrity")
async def verify_chain() -> Dict[str, Any]:
    """Verify the SHA-256 tamper-evident audit chain."""
    ok, errors = _chain.verify()
    return {
        "chain_ok": ok,
        "entries":  len(_chain.export()),
        "errors":   errors,
    }


@app.get("/chain/export", summary="Export full audit chain")
async def export_chain():
    """Export all audit chain entries in chronological order."""
    return _chain.export()


@app.get("/health", summary="Liveness check")
async def health() -> Dict[str, str]:
    return {
        "status":     "ok",
        "engine":     "deterministic",
        "arithmetic": "fractions.Fraction",
        "version":    "1.0.0",
    }
