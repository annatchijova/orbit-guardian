# 🦉 ORBIT-GUARDIAN 🦉

![ORBIT-GUARDIAN](screens/guardian.png)

> **Forensic MR audit for GitLab Orbit.**  
> Detects authorship anomalies, obfuscated payloads, and social engineering in merge requests  
> using deterministic rational arithmetic — no LLM in the scoring path.

**GitLab Transcend project-sprint 2026 · Showcase Track**
**License: MIT · Author: Anna Tchijova, VIGÍA AI Collective**

## ▶️ [Live Demo → orbit-guardian-orcin.vercel.app](https://orbit-guardian-orcin.vercel.app)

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

### EntropyCore (from STYLOMETRY)
Detects obfuscated payloads in MR diffs:
- **BASE64_INJECTION**: regex `[A-Za-z0-9+/]{60,}={0,2}` — classic `eval(decode(b64decode(...)))` pattern
- **LOCALIZED_PAYLOAD**: Shannon entropy + Gini locality index — high-entropy clusters in source code
- **NEAR_PERFECT_ENTROPY**: global entropy > 7.9 bits/byte (strong encryption indicator)

### SemioticCore (from STYLOMETRY)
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

**≥2 independent cores must fire** before ORBIT-GUARDIAN issues a full verdict.

A single core firing is **not silently suppressed to PASS** — instead, its score is damped by a 0.6× corroboration penalty (graduated, not a hard zero). This mirrors VIGÍA's Noisy-OR confidence penalty for evidence from fewer than the required number of independent sources.

Ceiling property: a single core — however severe — can reach at most `REQUIRE_REVIEW`, never `BLOCK`, without a second independent source corroborating it.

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
**Zero floating-point in the scoring decision path.** Full reproducibility, no rounding drift.

---

## GitLab Orbit Integration

ORBIT-GUARDIAN uses **GitLab Orbit Local** (CLI `orbit`, `orbit-knowledge-graph` v0.78.0), not Orbit Remote/MCP. Orbit Remote requires contributor access approval which is not guaranteed within the project-sprint delivery window. Orbit Local is self-service and explicitly permitted by the project-sprint rules ("via the API, CLI, or skill interface").

### What Orbit Local provides

`orbit index <repo_path>` builds a static code graph (definitions, imports, calls, inheritance) stored in a local DuckDB database at `~/.orbit/graph.duckdb`. It does not provide git history, contributor patterns, or pipeline data — those are Orbit Remote features.

### Blast radius signal

`orbit_graph.blast_radius(project_id, file_path)` counts **how many distinct files contain a Definition that CALLS or EXTENDS a Definition living in `file_path`**, scoped to `project_id`. This measures structural impact: if a file has high blast radius, changes to it affect many other files.

The query uses 3 branches to resolve all Python call patterns:
- **Branch 1** — direct `Definition→Definition` (intra-file helpers, cross-file `EXTENDS`)
- **Branch 2** — `Definition→ImportedSymbol` resolved by `import_path.identifier_name` (e.g. `from trace.chain import AuditChain`)
- **Branch 3** — `Definition→ImportedSymbol` where the identifier IS the module (e.g. `from cores import entropy` then `entropy.analyze()`)

Blast radius for orbit-guardian's own files (orbit 0.78.0, 2026-06):

| File | Blast radius | Interpretation |
|------|-------------|----------------|
| `backend/cores/entropy.py` | 2 | used by `app.py` + `test_determinism.py` |
| `backend/cores/semiotic.py` | 2 | used by `app.py` + `test_determinism.py` |
| `backend/cores/manipulation.py` | 2 | used by `app.py` + `test_determinism.py` |
| `backend/cores/verdict.py` | 2 | used by `app.py` + `test_determinism.py` |
| `backend/trace/chain.py` | 2 | used by `app.py` + `test_determinism.py` |
| `backend/trace/narrator.py` | 1 | used by `app.py` |
| `backend/models.py` | 1 | used by `app.py` |
| `backend/app.py` | 0 | entry point, nothing imports it |

Suggested threshold **N=2**: a file with blast_radius ≥ 2 is a shared dependency used by multiple independent consumers.

### How blast radius is used in scoring

The blast radius signal is intended as a combinatorial factor: a file with high blast radius AND urgency/manipulation signals from other cores is a stronger finding than urgency alone. It is never used as a standalone signal that can trigger any verdict by itself.

### Known Limitations

**`_fog()` in `manipulation.py`:** The Gunning Fog Index uses floating-point arithmetic internally (`math.log2` is not involved, but division produces floats). The result is immediately quantized to `Fraction(round(raw * 1000), 1000)` — declared precision ±0.0005 — before any threshold comparison. The float never escapes into the scoring path.

**`_shannon_bytes()` in `entropy.py`:** Shannon entropy uses `math.log2` (float). The raw value is quantized to `Fraction(int(entropy * 10000), 10000)` before any comparison. The float is contained. **Note:** the docstring claim "zero floating-point in the scoring path" in both these files should be read as "zero floating-point in threshold comparisons and verdict arithmetic," not as "no float ever computed anywhere." The float computation is unavoidable for logarithmic formulas; the containment boundary is the explicit quantization step.

**Blast radius — `source_kind='File'` excluded:** Module-level callers (`source_kind='File'`, ~5% of CALLS edges) are not counted in blast_radius. This is deliberate.

**`~/.orbit/graph.duckdb` is a shared database** for all repos indexed on this machine. Every query in `orbit_graph.py` filters by `project_id` explicitly. Never run a raw query against `gl_definition` or `gl_edge` without a `project_id` filter.

---

## Running tests

```bash
cd backend
python3 -m pytest tests/ -v
```

48 tests covering all forensic cores, verdict engine, audit chain, devil advocate, and Orbit integration.

For a standalone determinism check (no pytest knowledge required):

```bash
cd backend
python3 check_determinism.py
```

Exit code 0 = all deterministic. Exit code 1 = violation found.

---

## Installation

### 1. Deploy the backend

```bash
git clone https://gitlab.com/anna.tchijova/orbit-guardian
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
python3 -m pytest tests/ -v
```

48 tests covering:
- EntropyCore (6 tests): clean diff, base64 detection, determinism, `_shannon_bytes` determinism
- SemioticCore (7 tests): urgency, authority, negation suppression, synergy
- ManipulationCore (6 tests): Grice violations, Cialdini patterns, determinism
- VerdictEngine (7 tests): corroboration gate (graduated penalty), regression lock for BASE64+single-core false negative, threshold mapping, synergy multiplier, Fraction types
- DevilAdvocate (9 tests): PASS→None, non-PASS→populated dict, signal mapping, engine integration
- AuditChain (5 tests): append, verify, tamper detection, genesis hash, disk reload continuity
- OrbitGraph (8 tests): reindex, resolve_project_id, blast_radius against real fixture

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

## Forensic Integrity

ORBIT-GUARDIAN inherits tamper-evident audit patterns from [VIGÍA](https://github.com/annatchijova/vigia-intent-analysis),
a deterministic forensic engine with 110K+ LOC:

- **SHA-256 hash chain**: Every audit step is linked to the previous
- **Fraction scoring**: `fractions.Fraction` — zero floating-point drift
- **Corroboration gate**: ≥2 independent cores must agree before BLOCK
- **Trace ID**: Unique identifier for each audit, verifiable offline

---

## Inspiration

ORBIT-GUARDIAN builds on ideas from prior forensic open source projects by the same author — available on [GitHub](https://github.com/annatchijova) and [GitLab](https://gitlab.com/anna.tchijova). The forensic cores were designed from scratch for this project, inspired by patterns established in those earlier works.

ORBIT-GUARDIAN: © 2026 Anna Tchijova, VIGÍA AI Collective · MIT License.  
VIGÍA: © 2026 Anna Tchijova, VIGÍA AI Collective · Apache 2.0 License.

---

## What ORBIT-GUARDIAN does NOT do

- It does not modify code or repository settings
- It does not auto-approve or auto-merge any MR
- It does not replace code review — it surfaces evidence for human reviewers
- It does not use an LLM in its scoring pipeline

*"Don't audit the code. Audit the human who pushed it."*

---

## Screenshots

![Architecture](screens/orbit.png)

### Terminal demo — all four scenarios

![Scenario 1 — PASS](screens/Screenshot%20from%202026-06-20%2017-45-31.png)
![Scenario 2 — WARN](screens/Screenshot%20from%202026-06-20%2017-45-42.png)
![Scenario 3 — REQUIRE_REVIEW](screens/Screenshot%20from%202026-06-20%2017-45-47.png)
![Scenario 4 — BLOCK](screens/Screenshot%20from%202026-06-20%2017-45-51.png)

### Interactive demo UI

![UI — Scenarios tab](screens/Screenshot%20from%202026-06-20%2017-45-55.png)
![UI — WARN result](screens/Screenshot%20from%202026-06-20%2017-46-11.png)
![UI — REQUIRE_REVIEW result](screens/Screenshot%20from%202026-06-20%2017-46-19.png)
![UI — BLOCK result](screens/Screenshot%20from%202026-06-20%2017-46-23.png)
![UI — Audit Chain tab](screens/Screenshot%20from%202026-06-20%2017-46-26.png)
![UI — Architecture tab](screens/Screenshot%20from%202026-06-20%2017-53-59.png)
![UI — Explain tab](screens/Screenshot%20from%202026-06-20%2017-54-03.png)

---

## 🦉 The song

*ORBIT-GUARDIAN — by Olga Vasilieva*  
[🎵 Listen on Suno](https://suno.com/song/d1859c09-32f5-4d9b-8469-91891dbb945f)

```
Linters check the syntax, scanners check the site,
but nobody asks if the human feels right.

Is this developer real, pushing code in good faith?
Or an inside threat moving quiet through the gate?

GitLab Orbit is live, the system secure,
ORBIT-GUARDIAN runs, keeping pipelines pure.

Fire up the cores, let the signal ignite,
step into the system, into digital night.

(Verse 1)
Account takeover hits in the middle of the night,
base64 shadows hidden out of sight.
Social engineering says "merge it right away",
pressure in the message trying to shape the way.
But we don't trust urgency, we read the state,
intent comes first before it's too late.
Python fractions keep the scoring clean,
no floating drift inside the machine.
Everything stable, everything clear,
logic over fear.

(Chorus)
ORBIT-GUARDIAN! forensic engine online!
making social engineering collapse in real time!
Three independent cores checking every line,
sealed in a SHA-256 chain design.
Don't just audit the code that you see,
audit the human behind the machine.
Keep the pipeline clean, keep the signal true,
that's what we do.

(Verse 2)
EntropyCore scans the bytes in the dark,
finding hidden clusters, digital marks.

Shannon rises when complexity grows,
entropy reveals what the system knows.

SemioticCore reads communication flow,
what is said, and what is "meant to show".
Grice in the signals, meaning in disguise,
hidden intent between the lines.

ManipulationCore watches persuasion play,
Cialdini patterns in the things people say.
Authority, urgency, scarcity in disguise,
flags them all before they rise.

(Verse 3)
Two cores agree, then a warning appears,
preventing mistakes driven by fear.

Three cores aligned, signal amplified,
truth verified.

Under Daubert-style standards of proof we trust,
signals converge, decisions are just.

PASS, WARN, or REVIEW the flow,
that's how the system lets us know.

Type /guardian audit to run the scan,
or /guardian explain to understand.
```

---

*ORBIT-GUARDIAN · VIGÍA AI Collective · GitLab Transcend project-sprint 2026*
