# 🔭 ORBIT-GUARDIAN

> **Forensic MR audit for GitLab Orbit.**  
> Detects authorship anomalies, obfuscated payloads, and social engineering in merge requests  
> using deterministic rational arithmetic — no LLM in the scoring path.

**GitLab Transcend Hackathon 2026 · Showcase Track**  
**License: MIT · Author: Anna Tchijova, VIGÍA AI Collective**

---

## The problem

Current CI/CD pipelines check code quality (SonarQube, SAST, DAST) and syntax (linters).  
None of them ask: **"Is this person who they say they are, and are they acting in good faith?"**

Real attack vectors that bypass all existing checks:
- **Account takeover**: attacker pushes an MR with a base64-encoded payload hidden in one line, commits at 3am, uses a legitimate account name
- **Social engineering**: "URGENT: critical prod fix — per CTO order merge NOW" in the commit message, creating pressure to skip review
- **Insider threat**: developer slowly escalates privileges through a series of "small tweaks"

ORBIT-GUARDIAN fills this gap.

---

## What it does

ORBIT-GUARDIAN is a GitLab Orbit **skill + deterministic backend** that audits every MR for intent, not just correctness.

When installed as an Orbit skill, it:

1. **Receives** the MR event (diff, commit message, description, review comments)
2. **Runs** 3 independent forensic cores in parallel
3. **Aggregates** with a corroboration gate (≥2 cores must fire for non-PASS verdict)
4. **Seals** the finding in a SHA-256 tamper-evident audit chain
5. **Posts** a forensic report as an MR comment
6. **Explains** the verdict on `/guardian explain`

---

## Forensic cores

### EntropyCore (from STYLOMETRY-CI)
Detects obfuscated payloads in MR diffs:
- **BASE64_INJECTION**: regex `[A-Za-z0-9+/]{60,}={0,2}` — classic `eval(decode(b64decode(...)))` pattern
- **LOCALIZED_PAYLOAD**: Shannon entropy + Gini locality index — high-entropy clusters in source code
- **NEAR_PERFECT_ENTROPY**: global entropy > 7.9 bits/byte (strong encryption indicator)

### SemioticCore (from STYLOMETRY-CI)
Detects manipulative intent in commit messages and MR descriptions:
- `URGENCY_INJECTION`: "hotfix production", "bypass master block", "urgente"
- `AUTHORITY_DROPPING`: "per CTO order", "management requested"
- `CARNEGIE_HELPER_TRAP`: "let me help you", "si querés te doy una mano"
- `OBFUSCATION_INTENT`: "run silent", "hidden routine"
- Synergy rules: pattern co-occurrence amplification

### ManipulationCore (from CORVUS)
Detects social engineering across commit message, description, and review comments:
- **Grice MANNER**: Gunning Fog Index > 16, high ambiguity marker density
- **Grice QUALITY**: certainty immediately followed by hedging (contradiction)
- **Grice RELATION**: off-topic compliment preceding a sensitive request
- **Grice QUANTITY**: < 20 words but references passwords / tokens / credentials
- **Carnegie**: flattery, emotional_urgency, false_familiarity, lesser_evil
- **Cialdini**: AUTHORITY, SCARCITY, RECIPROCITY, COMMITMENT, SOCIAL_PROOF, LIKING

---

## Verdict scale

| Verdict | MCP Score | Action |
|---------|-----------|--------|
| `PASS` | < 20% | No forensic concerns. Standard review. |
| `WARN` | 20–35% | Minor anomalies logged. Security team notified. |
| `REQUIRE_REVIEW` | 35–75% | Security review required before merge. |
| `BLOCK` | ≥ 75% | Critical findings. **Do not merge.** |

---

## Corroboration gate

**≥2 independent cores must fire** before ORBIT-GUARDIAN issues any non-PASS verdict.

A single anomalous signal cannot produce a warning — this prevents false positives and mirrors the Daubert evidentiary standard used in forensic science.

When ≥3 cores fire simultaneously, a **synergy multiplier of ×1.3** is applied.

---

## Architecture

```
GitLab MR event
       │
       ▼
Orbit Skill (skills/SKILL.md)
       │ glab api → diff, notes, metadata
       │ curl POST /audit
       ▼
FastAPI /audit  (backend/app.py)
       │
       ├── EntropyCore    → analyze diff bytes
       ├── SemioticCore   → analyze commit message + description
       └── ManipulationCore → analyze full text (Grice + Carnegie/Cialdini)
       │
       ▼
VerdictEngine
  corroboration gate (≥2 fired)
  weighted aggregate (fractions.Fraction)
  synergy multiplier (×1.3 if ≥3)
  threshold → PASS / WARN / REQUIRE_REVIEW / BLOCK
       │
       ▼
AuditChain.append()  SHA-256 tamper-evident seal
       │
       ▼
Narrator.comment_md()  GitLab Markdown
       │
glab api POST /notes  → MR comment posted
```

### Scoring arithmetic

All scores, weights, and thresholds use Python `fractions.Fraction`.  
**Zero floating-point in the decision path.** Full reproducibility, no rounding drift.

---

## Installation

### 1. Deploy the backend

```bash
git clone https://gitlab.com/vigia-ai-collective/orbit-guardian
cd orbit-guardian

pip install -r requirements.txt
cd backend
uvicorn app:app --host 0.0.0.0 --port 8000
```

Or deploy to Vercel / Cloud Run / Fly.io. The backend has no external dependencies beyond Python stdlib + FastAPI.

### 2. Set environment variables

```bash
export GITLAB_TOKEN=<token with read_api + write_notes>
export ORBIT_GUARDIAN_URL=https://your-deployment.example.com
```

### 3. Install the Orbit skill

In your GitLab Duo Agent, configure the skill using `skills/SKILL.md`.  
Set `ORBIT_GUARDIAN_URL` in the agent's environment.

### 4. Trigger an audit

The skill activates automatically when:
- An MR is opened or updated (via Orbit event)
- A reviewer types `/guardian audit` in an MR comment
- A reviewer types `/guardian explain` to get the full breakdown

---

## Running tests

```bash
cd backend
python3 -m pytest tests/test_determinism.py -v
```

28 tests covering:
- EntropyCore (5 tests): clean diff, base64 detection, determinism
- SemioticCore (7 tests): urgency, authority, negation suppression, synergy
- ManipulationCore (6 tests): Grice violations, Cialdini patterns, determinism
- VerdictEngine (6 tests): corroboration gate, threshold mapping, synergy multiplier, Fraction types
- AuditChain (4 tests): append, verify, tamper detection, genesis hash

---

## API reference

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/audit` | POST | Run full forensic audit on MR payload |
| `/audit/gitlab` | POST | Fetch MR from GitLab API, then audit |
| `/explain/{trace_id}` | GET | Expanded breakdown for `/guardian explain` |
| `/chain/verify` | GET | Verify audit chain integrity |
| `/chain/export` | GET | Export all chain entries |
| `/health` | GET | Liveness check |

---

## Module provenance

ORBIT-GUARDIAN is built by adapting modules from 3 prior forensic projects:

| Module | Source | License |
|--------|--------|---------|
| `cores/entropy.py` | STYLOMETRY-CI `entropy_core.py` | Apache 2.0 → MIT |
| `cores/semiotic.py` | STYLOMETRY-CI `semiotic_core.py` | Apache 2.0 → MIT |
| `cores/manipulation.py` | CORVUS `l1_grice.py` + `l2_carnegie_cialdini.py` | Apache 2.0 → MIT |
| `cores/verdict.py` | CORVUS `verdict/engine.py` + VIGÍA patterns | Apache 2.0 → MIT |
| `trace/chain.py` | CRONOS `chain.py` | Apache 2.0 → MIT |
| `trace/narrator.py` | CRONOS `narrator.py` | Apache 2.0 → MIT |

All source projects: © 2026 Anna Tchijova, VIGÍA AI Collective.

---

## What ORBIT-GUARDIAN does NOT do

- It does not modify code or repository settings
- It does not auto-approve or auto-merge any MR
- It does not replace code review — it surfaces evidence for human reviewers
- It does not use an LLM in its scoring pipeline

*"Don't audit the code. Audit the human who pushed it."*

---

*ORBIT-GUARDIAN · VIGÍA AI Collective · GitLab Transcend Hackathon 2026*
