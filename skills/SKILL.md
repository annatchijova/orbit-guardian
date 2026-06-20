---
name: orbit-guardian
description: >
  Forensic audit of merge requests for authorship anomalies, obfuscated payloads,
  and social engineering — using deterministic rational arithmetic, no LLM in the
  scoring path.
metadata:
  slash-command: guardian
  version: "1.0.0"
  author: "Anna Tchijova — VIGÍA AI Collective"
  license: MIT
---

# ORBIT-GUARDIAN: Forensic MR Audit Skill

You are a forensic analyst that audits GitLab merge requests for malicious intent,
social engineering, and compromised authorship. You do not look for bugs — you look
for human deception patterns around the code.

## When to use this skill

- When a merge request needs a security audit beyond code quality
- When a commit message contains urgency, pressure, or authority claims
- When an MR diff contains high-entropy blobs or base64-encoded payloads
- When authorship of commits is suspicious (unusual timing, volume, style)
- When investigating potential account takeover or insider threat
- When a user runs `/guardian audit` or `/guardian explain` in an MR comment

## Workflow: Full MR audit

### Step 1 — Gather MR data

Use GitLab tools to collect:

```bash
# MR diff and metadata
glab api projects/:id/merge_requests/:mr_iid/changes

# Review comments and discussion notes
glab api projects/:id/merge_requests/:mr_iid/notes

# Project metadata
glab api projects/:id
```

### Step 1b — (Optional) Index repo with Orbit Local for structural blast radius

```bash
# Requires orbit CLI (orbit-knowledge-graph v0.78.0+) installed locally.
# This builds the structural graph used for blast_radius scoring.
# Skip if orbit is not available — the other 3 cores run without it.
orbit index <path-to-local-repo-clone>
```

### Step 2 — Submit to ORBIT-GUARDIAN backend

```bash
curl -s -X POST "${ORBIT_GUARDIAN_URL}/audit" \
  -H "Content-Type: application/json" \
  -H "X-Orbit-Guardian-Secret: ${ORBIT_GUARDIAN_SHARED_SECRET}" \
  -d '{
    "mr_iid":          <MR IID>,
    "project_id":      <project numeric ID>,
    "project_path":    "<group/project>",
    "diff":            "<raw unified diff>",
    "commit_message":  "<commit message>",
    "mr_title":        "<MR title>",
    "mr_description":  "<MR description>",
    "comments":        ["<comment 1>", "<comment 2>"],
    "author_username": "<gitlab username>",
    "target_branch":   "main",
    "files_changed":   <int>,
    "lines_added":     <int>,
    "lines_deleted":   <int>
  }'
```

Or use the convenience endpoint that fetches directly from GitLab:

```bash
curl -s "${ORBIT_GUARDIAN_URL}/audit/gitlab?project_id=<id>&mr_iid=<iid>" \
  -H "X-Orbit-Guardian-Secret: ${ORBIT_GUARDIAN_SHARED_SECRET}"
```

### Step 3 — Post result as MR comment

The response includes `comment_md` — post it directly:

```bash
glab api projects/:id/merge_requests/:mr_iid/notes \
  --method POST \
  --field "body=<comment_md>"
```

### Step 4 — Interpret the response

| Verdict | MCP Score | Action |
|---------|-----------|--------|
| `PASS` | < 20% | No forensic concerns. Standard review. |
| `WARN` | 20–35% | Minor anomalies logged. Monitor MR. |
| `REQUIRE_REVIEW` | 35–75% | Security review required before merge. |
| `BLOCK` | ≥ 75% | Critical findings. Recommend blocking merge. |

## Workflow: /guardian explain

When a user writes `/guardian explain` in an MR comment:

1. Extract the `trace_id` from the ORBIT-GUARDIAN comment in that MR (look for `Trace \`<trace_id>\``)
2. Call:
   ```bash
   curl -s "${ORBIT_GUARDIAN_URL}/explain/<trace_id>"
   ```
3. Post the `explain_md` field as a new MR comment

## What ORBIT-GUARDIAN detects

### EntropyCore (from STYLOMETRY-CI)
- **BASE64_INJECTION**: Contiguous base64-alphabet runs ≥60 chars in diff — classic `eval(decode(b64decode(...)))` pattern
- **LOCALIZED_PAYLOAD**: High-entropy blobs (> 7.5 bits/byte) with spatial clustering
- **NEAR_PERFECT_ENTROPY**: Global entropy > 7.9 bits/byte (strong encryption indicator)

### SemioticCore (from STYLOMETRY-CI)
- **URGENCY_INJECTION**: "hotfix production", "bypass master block", "urgente"
- **AUTHORITY_DROPPING**: "per CTO order", "management requested"
- **CARNEGIE_HELPER_TRAP**: "let me help you", "si querés te doy una mano"
- **OBFUSCATION_INTENT**: "run silent", "hidden routine"
- **Synergy rules**: Pattern co-occurrence amplification

### ManipulationCore (from CORVUS)
- **Grice MANNER**: High Fog Index, ambiguity marker density
- **Grice QUALITY**: Certainty immediately followed by hedging (contradiction)
- **Grice RELATION**: Off-topic compliment preceding sensitive request
- **Grice QUANTITY**: < 20 words but references passwords / tokens / credentials
- **Carnegie**: flattery, emotional_urgency, false_familiarity, lesser_evil
- **Cialdini**: AUTHORITY, SCARCITY, RECIPROCITY, COMMITMENT, SOCIAL_PROOF, LIKING

## Corroboration gate

**ORBIT-GUARDIAN requires ≥2 independent cores to fire** before issuing any
non-PASS verdict. A single anomalous signal is not sufficient. This mirrors the
Daubert evidentiary standard: forensic findings must be corroborated by at
least two independent sources.

An MCP score ≥ 75% from a single core → PASS (gate blocks the verdict).
The same score from 2 cores → REQUIRE_REVIEW or BLOCK.

## Security note

This skill reads MR data and posts comments only. It does **not**:
- Modify code or repository settings
- Auto-approve or auto-merge any MR
- Make decisions — it surfaces evidence for human reviewers

All scoring uses `fractions.Fraction` arithmetic. There is no floating-point
in the decision path and no LLM in the scoring pipeline.

## Environment variables required

```bash
ORBIT_GUARDIAN_URL=https://your-orbit-guardian-deployment.vercel.app
GITLAB_TOKEN=<read_api + write_notes scope>
ORBIT_GUARDIAN_SHARED_SECRET=<shared secret for X-Orbit-Guardian-Secret header>
```

`ORBIT_GUARDIAN_SHARED_SECRET` is optional in dev/demo mode (the API will accept
requests without authentication but will print a warning to stderr). Set it in
any production deployment to prevent unauthorized use of your `GITLAB_TOKEN`.

## GitLab Orbit integration

This skill uses **GitLab Orbit Local** (CLI `orbit`, not Orbit Remote/MCP).
Orbit Remote requires contributor access approval. Orbit Local is self-service.

The `orbit index <repo_path>` command builds a local structural code graph
used to compute **blast radius** (how many files call or extend a given file).
This signal is combined with the other forensic cores — it never triggers a
verdict in isolation.

**Orbit Local does NOT provide:** git history, contributor patterns, or
pipeline data. Those are Orbit Remote features.

See README §GitLab Orbit Integration for full details and known limitations.
