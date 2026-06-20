"""
ORBIT-GUARDIAN — Narrator
Adapted from CRONOS narrator.py (Apache 2.0 → MIT)

Synthesizes human-readable GitLab MR comments from forensic audit results.
No LLM required — deterministic rule-based NLG.

Outputs:
  - comment_md()  → full markdown for MR comment
  - explain_md()  → expanded breakdown for /guardian explain
"""

from fractions import Fraction
from typing import Any, Dict, List, Optional


_VERDICT_EMOJI = {
    "PASS":           "✅",
    "WARN":           "⚠️",
    "REQUIRE_REVIEW": "🔶",
    "BLOCK":          "🚫",
}

_VERDICT_LABEL = {
    "PASS":           "No forensic concerns",
    "WARN":           "Minor anomalies logged",
    "REQUIRE_REVIEW": "Security review required",
    "BLOCK":          "Critical findings — recommend blocking merge",
}

_ACTION = {
    "PASS":           "Standard review process may proceed.",
    "WARN":           "Monitor this MR. Security team notified.",
    "REQUIRE_REVIEW": "Do not merge until the security team has reviewed the forensic report.",
    "BLOCK":          "**Do not merge.** Escalate to security team immediately. Evidence bundle sealed.",
}


def _pct(f: Fraction) -> str:
    return f"{round(float(f) * 100)}%"


def comment_md(
    verdict: str,
    mcp: Fraction,
    signals: List[Dict],
    audit_hash: str,
    trace_id: str,
    mr_ref: str,
    cores_fired: int,
    total_cores: int,
    devil_advocate: Optional[Dict] = None,
) -> str:
    """
    Generate the short MR comment posted by ORBIT-GUARDIAN.
    """
    emoji = _VERDICT_EMOJI.get(verdict, "❓")
    label = _VERDICT_LABEL.get(verdict, verdict)
    action = _ACTION.get(verdict, "")

    lines = [
        f"## {emoji} ORBIT-GUARDIAN FORENSIC AUDIT",
        f"",
        f"**Verdict:** `{verdict}` — {label}  ",
        f"**MCP Score:** {_pct(mcp)} ({mcp.numerator}/{mcp.denominator})  ",
        f"**Cores fired:** {cores_fired}/{total_cores}  ",
        f"**MR:** {mr_ref}  ",
        f"",
    ]

    if signals:
        lines.append("**Forensic signals:**")
        for s in signals[:10]:
            core = s.get("core", "")
            sig  = s.get("signal", "")
            lines.append(f"- `[{core}]` {sig}")
        if len(signals) > 10:
            lines.append(f"- … and {len(signals) - 10} more (see `/guardian explain`)")
        lines.append("")

    if devil_advocate:
        lines.append("")
        lines.append("**Contrahipótesis** *(señal no confirmada — requiere revisión humana)*")
        lines.append(f"> {devil_advocate['counter_hypothesis']}")
        lines.append("")
        lines.append(f"*Para falsificar: {devil_advocate['what_would_falsify']}*")
        lines.append("")

    lines.append(action)
    lines.append("")
    lines.append(
        f"<sub>Trace `{trace_id[:12]}…` · Chain `{audit_hash[:16]}…` "
        f"· [ORBIT-GUARDIAN](https://gitlab.com/anna.tchijova/orbit-guardian) "
        f"v1.0 · Deterministic · No LLM in scoring path</sub>"
    )

    return "\n".join(lines)


def explain_md(
    verdict: str,
    mcp: Fraction,
    signals: List[Dict],
    audit_hash: str,
    trace_id: str,
    mr_ref: str,
    cores_fired: int,
    total_cores: int,
    chain_ok: bool,
    devil_advocate: Optional[Dict] = None,
) -> str:
    """
    Generate the expanded forensic breakdown for /guardian explain.
    """
    emoji = _VERDICT_EMOJI.get(verdict, "❓")
    label = _VERDICT_LABEL.get(verdict, verdict)

    lines = [
        f"## {emoji} ORBIT-GUARDIAN — Full Forensic Report",
        f"",
        f"| Field | Value |",
        f"|-------|-------|",
        f"| Verdict | `{verdict}` — {label} |",
        f"| MCP Score | {_pct(mcp)} (`{mcp.numerator}/{mcp.denominator}`) |",
        f"| Cores fired | {cores_fired}/{total_cores} |",
        f"| MR | {mr_ref} |",
        f"| Trace ID | `{trace_id}` |",
        f"| Chain hash | `{audit_hash}` |",
        f"| Chain integrity | {'✅ Verified' if chain_ok else '❌ BROKEN'} |",
        f"",
        f"### Scoring architecture",
        f"",
        f"```",
        f"Corroboration gate : ≥{2} cores must fire (fired: {cores_fired})",
        f"Arithmetic         : fractions.Fraction — zero floating-point in scoring path",
        f"Synergy multiplier : ×1.3 when ≥3 cores fire simultaneously",
        f"```",
        f"",
        f"### All forensic signals ({len(signals)} total)",
        f"",
    ]

    by_core: Dict[str, List[str]] = {}
    for s in signals:
        core = s.get("core", "unknown")
        by_core.setdefault(core, []).append(s.get("signal", ""))

    for core, sigs in by_core.items():
        lines.append(f"**{core}**")
        for sig in sigs:
            lines.append(f"- {sig}")
        lines.append("")

    if devil_advocate:
        lines += [
            "### Contrahipótesis",
            "",
            f"**Señal dominante:** `{devil_advocate['dominant_signal']}`",
            "",
            f"**Explicación alternativa:** {devil_advocate['counter_hypothesis']}",
            "",
            f"**Para falsificar:** {devil_advocate['what_would_falsify']}",
            "",
            f"*{devil_advocate['note']}*",
            "",
        ]

    lines += [
        "### Verdict scale",
        "",
        "| Verdict | MCP threshold | Meaning |",
        "|---------|--------------|---------|",
        "| PASS | < 20% | No concerns |",
        "| WARN | 20–35% | Minor anomalies |",
        "| REQUIRE_REVIEW | 35–75% | Security review required |",
        "| BLOCK | ≥ 75% | Critical findings |",
        "",
        "### Corroboration gate",
        "",
        "ORBIT-GUARDIAN requires **≥2 independent cores** to fire before issuing any "
        "non-PASS verdict. A single signal is insufficient — this mirrors the Daubert "
        "standard: findings must be corroborated by independent evidence sources.",
        "",
        f"<sub>ORBIT-GUARDIAN v1.0 · Apache 2.0 → MIT · "
        f"[gitlab.com/anna.tchijova/orbit-guardian]"
        f"(https://gitlab.com/anna.tchijova/orbit-guardian)</sub>",
    ]

    return "\n".join(lines)
