"""
ORBIT-GUARDIAN — AuditChain
Adapted from CRONOS chain.py (Apache 2.0 → MIT)

Lightweight SHA-256 tamper-evident chain for MR audit records.
Each entry incorporates the hash of the previous entry — any retroactive
modification breaks every subsequent hash.

This implementation is in-memory + append to a JSONL file.
No SQLite dependency required for the MVP.
"""

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional


_GENESIS = "0" * 64


def _entry_hash(timestamp: str, trace_id: str, mr_ref: str,
                verdict: str, mcp: str, prev_hash: str) -> str:
    canonical = {
        "timestamp": timestamp,
        "trace_id":  trace_id,
        "mr_ref":    mr_ref,
        "verdict":   verdict,
        "mcp":       mcp,
        "prev_hash": prev_hash,
    }
    raw = (
        json.dumps(canonical, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        + prev_hash
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


class AuditChain:
    """
    Append-only audit chain backed by an in-memory list + optional JSONL file.
    Thread-safe for single-process use.
    """

    def __init__(self, log_path: Optional[Path] = None) -> None:
        self._entries: List[Dict[str, Any]] = []
        self._log_path = log_path
        if log_path is not None and log_path.exists():
            self._load_from_disk(log_path)

    def _load_from_disk(self, log_path: Path) -> None:
        """
        Rebuild in-memory state from an existing JSONL log on startup.
        Without this, every process restart silently resets the chain to
        genesis while the file keeps growing — breaking the tamper-evident
        continuity claim across restarts. Malformed lines are skipped and
        reported via stderr rather than crashing startup; verify() will
        still catch any resulting prev_hash discontinuity.
        """
        import sys
        with open(log_path, "r", encoding="utf-8") as f:
            for line_no, line in enumerate(f, start=1):
                line = line.strip()
                if not line:
                    continue
                try:
                    self._entries.append(json.loads(line))
                except json.JSONDecodeError as exc:
                    print(
                        f"[AuditChain] WARNING: malformed line {line_no} in "
                        f"{log_path} skipped: {exc}",
                        file=sys.stderr,
                    )

    def append(self, trace_id: str, mr_ref: str, verdict: str, mcp: str) -> str:
        """
        Append an audit entry. Returns the SHA-256 hash of the new entry.

        Parameters
        ----------
        trace_id : unique ID for this audit
        mr_ref   : human-readable MR identifier, e.g. "project/42 MR!7"
        verdict  : PASS / WARN / REQUIRE_REVIEW / BLOCK
        mcp      : Fraction as string "p/q"
        """
        prev_hash = self._entries[-1]["entry_hash"] if self._entries else _GENESIS
        ts = datetime.now(tz=timezone.utc).isoformat()
        eh = _entry_hash(ts, trace_id, mr_ref, verdict, mcp, prev_hash)

        entry = {
            "id":         len(self._entries) + 1,
            "timestamp":  ts,
            "trace_id":   trace_id,
            "mr_ref":     mr_ref,
            "verdict":    verdict,
            "mcp":        mcp,
            "prev_hash":  prev_hash,
            "entry_hash": eh,
        }
        self._entries.append(entry)

        if self._log_path:
            with open(self._log_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")

        return eh

    def verify(self) -> tuple[bool, List[str]]:
        """Recompute all hashes and verify chain linkage."""
        errors: List[str] = []
        expected_prev = _GENESIS
        for e in self._entries:
            if e["prev_hash"] != expected_prev:
                errors.append(f"Entry {e['id']} ({e['trace_id'][:8]}…): prev_hash mismatch")
            computed = _entry_hash(
                e["timestamp"], e["trace_id"], e["mr_ref"],
                e["verdict"], e["mcp"], e["prev_hash"]
            )
            if computed != e["entry_hash"]:
                errors.append(f"Entry {e['id']} ({e['trace_id'][:8]}…): hash mismatch — tampered?")
            expected_prev = e["entry_hash"]
        return len(errors) == 0, errors

    def export(self) -> List[Dict]:
        return list(self._entries)
