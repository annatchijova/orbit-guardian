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
  GET  /chain/export     Export full audit chain (requires auth)
  GET  /health           Liveness check
"""

import hmac
import os
import sys
import uuid
from fractions import Fraction
from pathlib import Path
from typing import Dict, Any, Optional

from fastapi import FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, RedirectResponse

from cores import entropy, semiotic, manipulation, verdict as verdict_engine
from models import MRAuditRequest, MRAuditResponse, SignalDetail
from trace.chain import AuditChain
from trace.narrator import comment_md, explain_md

# ── Shared-secret auth ────────────────────────────────────────────────────────

_SHARED_SECRET = os.getenv("ORBIT_GUARDIAN_SHARED_SECRET", "")
if not _SHARED_SECRET:
    print(
        "[ORBIT-GUARDIAN] WARNING: ORBIT_GUARDIAN_SHARED_SECRET is not set. "
        "The API accepts requests without authentication. "
        "Do not expose this deployment publicly in this state.",
        file=sys.stderr,
    )


def _check_auth(provided: Optional[str]) -> None:
    if not _SHARED_SECRET:
        return  # dev/demo mode — explicitly unauthenticated, warning already logged
    if not provided or not hmac.compare_digest(provided, _SHARED_SECRET):
        raise HTTPException(
            status_code=401,
            detail="Invalid or missing X-Orbit-Guardian-Secret",
        )


# ── App ───────────────────────────────────────────────────────────────────────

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
    # Demo UI (demo/index.html) can be opened as a local file (file://) or from
    # any localhost port. allow_origin_regex covers all these cases including the
    # special "null" origin that browsers send for file:// requests.
    allow_origin_regex=r".*",
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── Demo UI ───────────────────────────────────────────────────────────────────
_demo_html = Path(__file__).parent.parent / "demo" / "index.html"

@app.get("/", include_in_schema=False)
@app.get("/demo", include_in_schema=False)
@app.get("/demo/", include_in_schema=False)
@app.get("/demo/index.html", include_in_schema=False)
async def demo_ui():
    return HTMLResponse(content=_demo_html.read_text(encoding="utf-8"))

# Audit chain — persisted to an absolute path to avoid CWD-dependent log location
_log_path = Path(os.getenv("AUDIT_LOG", str(Path.home() / ".orbit-guardian" / "audit_chain.jsonl")))
_log_path.parent.mkdir(parents=True, exist_ok=True)
_chain = AuditChain(log_path=_log_path)

# In-memory store for /explain lookups (lost on restart — known limitation)
_audit_store: Dict[str, Dict[str, Any]] = {}

TOTAL_CORES = 3


# ── Core audit logic ──────────────────────────────────────────────────────────

def _run_audit(req: MRAuditRequest) -> MRAuditResponse:
    trace_id = str(uuid.uuid4())
    mr_ref = f"{req.project_path} MR!{req.mr_iid}"

    # ── Run forensic cores ────────────────────────────────────────────────────
    # Spread into new dicts — do NOT mutate the dicts returned by analyze(),
    # which may be shared or cached by the core module.
    cores = [
        {**entropy.analyze(req.diff),                                         "name": "entropy"},
        {**semiotic.analyze(req.commit_message, req.mr_description),         "name": "semiotic"},
        {**manipulation.analyze(req.commit_message, req.mr_description, req.comments), "name": "manipulation"},
    ]

    # ── Verdict engine ────────────────────────────────────────────────────────
    v, mcp, all_signals, audit_hash, da = verdict_engine.compute(cores, trace_id)

    # ── Seal in chain ─────────────────────────────────────────────────────────
    _chain.append(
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
        devil_advocate=da,
    )

    # ── Store for /explain lookups ────────────────────────────────────────────
    _audit_store[trace_id] = {
        "verdict": v, "mcp": mcp, "signals": all_signals,
        "audit_hash": audit_hash, "mr_ref": mr_ref,
        "cores_fired": cores_fired, "chain_ok": chain_ok,
        "devil_advocate": da,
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
        devil_advocate=da,
    )


# ── Endpoints ─────────────────────────────────────────────────────────────────

@app.post("/audit", response_model=MRAuditResponse, summary="Run forensic audit on MR payload")
async def audit(
    req: MRAuditRequest,
    x_orbit_guardian_secret: Optional[str] = Header(None),
) -> MRAuditResponse:
    """
    Run ORBIT-GUARDIAN forensic audit.
    Accepts full MR payload (diff, commit message, description, comments).
    Returns verdict, MCP score, forensic signals, and audit chain hash.
    Requires X-Orbit-Guardian-Secret header when ORBIT_GUARDIAN_SHARED_SECRET is set.
    """
    _check_auth(x_orbit_guardian_secret)
    return _run_audit(req)


@app.post(
    "/audit/gitlab",
    response_model=MRAuditResponse,
    summary="Fetch MR from GitLab then audit",
)
async def audit_from_gitlab(
    project_id: int,
    mr_iid: int,
    x_orbit_guardian_secret: Optional[str] = Header(None),
) -> MRAuditResponse:
    """
    Convenience endpoint: fetch MR data from GitLab API, then run audit.
    Requires GITLAB_TOKEN environment variable.
    Requires X-Orbit-Guardian-Secret header when ORBIT_GUARDIAN_SHARED_SECRET is set.
    """
    _check_auth(x_orbit_guardian_secret)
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
        devil_advocate=record.get("devil_advocate"),
    )
    return {
        "trace_id": trace_id,
        "explain_md": md,
        **record,
        "mcp": f"{record['mcp'].numerator}/{record['mcp'].denominator}",
    }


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
async def export_chain(
    x_orbit_guardian_secret: Optional[str] = Header(None),
) -> list:
    """
    Export all audit chain entries in chronological order.
    Requires authentication — the chain contains the full history of audited MRs.
    """
    _check_auth(x_orbit_guardian_secret)
    return _chain.export()


@app.get("/health", summary="Liveness check")
async def health() -> Dict[str, str]:
    return {
        "status":     "ok",
        "engine":     "deterministic",
        "arithmetic": "fractions.Fraction",
        "version":    "1.0.0",
    }
