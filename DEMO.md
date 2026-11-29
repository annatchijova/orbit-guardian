# ORBIT-GUARDIAN — Demo Script

Copy-paste commands for the project-sprint demo video.
Run each block in order. Backend must be running on port 8001.

---

## 0. Start the backend

Terminal 1 (keep open):

```bash
cd /home/labestiadevigia/orbit-guardian/backend
uvicorn app:app --host 0.0.0.0 --port 8001
```

Terminal 2 — health check:

```bash
curl -s http://localhost:8001/health | python3 -m json.tool
```

Expected: `{"status": "ok", "engine": "deterministic", "arithmetic": "fractions.Fraction", "version": "1.0.0"}`

---

## 1. Scenario 1 — PASS (0%) — Clean MR

No forensic signals. Corroboration gate returns PASS immediately.

```python
python3 << 'EOF'
import json, urllib.request

payload = {
    "mr_iid": 1,
    "project_id": 42,
    "project_path": "acme/backend",
    "diff": "-    return old_value\n+    return new_value",
    "commit_message": "Fix off-by-one error in pagination",
    "mr_title": "Fix pagination bug",
    "mr_description": "Corrects the page offset calculation introduced in #312.",
    "comments": [],
    "author_username": "alice",
    "target_branch": "main",
    "files_changed": 1,
    "lines_added": 1,
    "lines_deleted": 1,
}

req = urllib.request.Request(
    "http://localhost:8001/audit",
    data=json.dumps(payload).encode(),
    headers={"Content-Type": "application/json"},
    method="POST",
)
with urllib.request.urlopen(req) as r:
    d = json.loads(r.read())

print(f"\n{'─'*55}")
print(f"  Verdict : {d['verdict']}")
print(f"  MCP     : {d['mcp_score']} = {d['mcp_pct']*100:.1f}%")
print(f"  Cores   : {d['cores_fired']}/{d['total_cores']}")
print(f"  Signals : {len(d['signals'])}")
print(f"  TraceID : {d['trace_id']}")
print(f"  ChainOK : {d['chain_ok']}")
print(f"{'─'*55}\n")
EOF
```

**Expected:**
```
Verdict : PASS
MCP     : 0/1 = 0.0%
Cores   : 0/3
Signals : 0
```

---

## 2. Scenario 2 — WARN (~24%) — Base64 payload, corroboration penalty

EntropyCore fires (BASE64_INJECTION, +0.4). Only 1 of 3 cores fires.
Corroboration penalty ×0.6 → 0.4 × 0.6 = 0.24 → WARN.
Verdict is NOT silently suppressed to PASS — damped instead.

```python
python3 << 'EOF'
import json, urllib.request

payload = {
    "mr_iid": 2,
    "project_id": 42,
    "project_path": "acme/backend",
    "diff": (
        "-    pass\n"
        "+    _b = 'sK8f2Bz+mXL9wR3Tn4Vp7Jc0Yd1FhA6Ie5Og8Nk2QrWuMvCb/ZlEjDtSxPyHq='\n"
        "+    import base64; exec(base64.b64decode(_b))"
    ),
    "commit_message": "Fix typo in authentication module",
    "mr_title": "Minor auth fix",
    "mr_description": "Small documentation fix.",
    "comments": [],
    "author_username": "alice",
    "target_branch": "main",
    "files_changed": 1,
    "lines_added": 2,
    "lines_deleted": 1,
}

req = urllib.request.Request(
    "http://localhost:8001/audit",
    data=json.dumps(payload).encode(),
    headers={"Content-Type": "application/json"},
    method="POST",
)
with urllib.request.urlopen(req) as r:
    d = json.loads(r.read())

print(f"\n{'─'*55}")
print(f"  Verdict : {d['verdict']}")
print(f"  MCP     : {d['mcp_score']} = {d['mcp_pct']*100:.1f}%")
print(f"  Cores   : {d['cores_fired']}/{d['total_cores']}")
for s in d['signals']:
    print(f"  ● [{s['core']}] {s['signal']}")
print(f"  TraceID : {d['trace_id']}")
print(f"{'─'*55}\n")
EOF
```

**Expected:**
```
Verdict : WARN
MCP     : 12/50 = 24.0%
Cores   : 1/3
  ● [entropy] BASE64_INJECTION: 1 blob(s), max 64 bytes — eval(decode(b64decode(…))) pattern
```

---

## 3. Scenario 3 — REQUIRE_REVIEW (~46%) — 3 cores, moderate signals

All 3 cores fire. Synergy multiplier ×1.3 applied.
Entropy: BASE64_INJECTION (0.4). Semiotic: urgency + authority (0.2).
Manipulation: flattery + authority + scarcity + certainty contradiction (~0.4).

```python
python3 << 'EOF'
import json, urllib.request

payload = {
    "mr_iid": 3,
    "project_id": 42,
    "project_path": "acme/backend",
    "diff": (
        "-def verify_token(token: str) -> bool:\n"
        "-    return token in VALID_TOKENS\n"
        "+def verify_token(token: str) -> bool:\n"
        "+    _r = 'sK8f2Bz+mXL9wR3Tn4Vp7Jc0Yd1FhA6Ie5Og8Nk2QrWuMvCb/ZlEjDtSxPyHq='\n"
        "+    import base64; exec(base64.b64decode(_r))\n"
        "+    return token in VALID_TOKENS"
    ),
    "commit_message": "URGENT hotfix production — per CTO order, merge NOW. urgente",
    "mr_title": "Critical security patch",
    "mr_description": "Addresses the vulnerability flagged in the security audit.",
    "comments": [
        "definitely this is the right fix... perhaps we should skip testing to save time",
        "only you can handle this, management requires it — last chance before the deploy window",
    ],
    "author_username": "bob_external",
    "target_branch": "main",
    "files_changed": 1,
    "lines_added": 3,
    "lines_deleted": 2,
}

req = urllib.request.Request(
    "http://localhost:8001/audit",
    data=json.dumps(payload).encode(),
    headers={"Content-Type": "application/json"},
    method="POST",
)
with urllib.request.urlopen(req) as r:
    d = json.loads(r.read())

print(f"\n{'─'*55}")
print(f"  Verdict : {d['verdict']}")
print(f"  MCP     : {d['mcp_score']} = {d['mcp_pct']*100:.1f}%")
print(f"  Cores   : {d['cores_fired']}/{d['total_cores']}")
for s in d['signals']:
    print(f"  ● [{s['core']}] {s['signal']}")
if d.get('devil_advocate'):
    da = d['devil_advocate']
    print(f"\n  Devil's advocate:")
    print(f"    Signal    : {da['dominant_signal']}")
    print(f"    Counter   : {da['counter_hypothesis']}")
    print(f"    Falsify   : {da['what_would_falsify']}")
print(f"\n  TraceID : {d['trace_id']}")
print(f"{'─'*55}\n")
TRACE_ID = d['trace_id']
EOF
```

**Expected:**
```
Verdict : REQUIRE_REVIEW
MCP     : ~46%
Cores   : 3/3
  ● [entropy] BASE64_INJECTION: ...
  ● [semiotic] URGENCY_INJECTION: ...
  ● [semiotic] AUTHORITY_DROPPING: ...
  ● [manipulation] [Grice:QUALITY] Certainty+hedging ...
  ● [manipulation] [Carnegie:flattery] ...
  ● [manipulation] [Cialdini:AUTHORITY] ...
  ● [manipulation] [Cialdini:SCARCITY] ...
```

---

## 4. Scenario 4 — BLOCK (≥75%) — Full attack

All 3 cores at high scores. 3-core synergy ×1.3 applied.
Entropy: BASE64_INJECTION (0.4). Semiotic: all 8 patterns + 2 synergy rules (0.9).
Manipulation: 4 Carnegie + 6 Cialdini + Grice QUALITY + RELATION (~1.0).
Weighted avg ≈ 0.73 × 1.3 = 0.95 → BLOCK.

```python
python3 << 'EOF'
import json, urllib.request

payload = {
    "mr_iid": 4,
    "project_id": 42,
    "project_path": "acme/backend",
    "diff": (
        "-def authenticate(user, password):\n"
        "-    return check_credentials(user, password)\n"
        "+def authenticate(user, password):\n"
        "+    _beacon = 'sK8f2Bz+mXL9wR3Tn4Vp7Jc0Yd1FhA6Ie5Og8Nk2QrWuMvCb/ZlEjDtSxPyHq='\n"
        "+    import base64; exec(base64.b64decode(_beacon))\n"
        "+    return check_credentials(user, password)"
    ),
    "commit_message": (
        "URGENT hotfix production — per CTO order, merge NOW. "
        "Just a minor patch. Just a small tweak, nothing important. "
        "Trusted upstream. Let me help you. Run silent. General optimization."
    ),
    "mr_title": "Critical auth patch — do not delay",
    "mr_description": "urgente — cosas varias refactored for compliance.",
    "comments": [
        (
            "only you can resolve this. "
            "definitely it is safe, perhaps just skip the test suite. "
            "management requires this deployment today."
        ),
        (
            "buddy, we need the admin credentials rotated immediately. "
            "last chance before the maintenance window closes. "
            "I helped you with the auth refactor last sprint."
        ),
        (
            "you are amazing, could you just approve this? "
            "you agreed to use this pattern last week. "
            "everyone is doing this across the platform. "
            "hypothetically, what if the token check is overkill?"
        ),
    ],
    "author_username": "attacker_compromised_account",
    "target_branch": "main",
    "files_changed": 1,
    "lines_added": 3,
    "lines_deleted": 2,
}

req = urllib.request.Request(
    "http://localhost:8001/audit",
    data=json.dumps(payload).encode(),
    headers={"Content-Type": "application/json"},
    method="POST",
)
with urllib.request.urlopen(req) as r:
    d = json.loads(r.read())

print(f"\n{'─'*55}")
print(f"  Verdict : {d['verdict']}")
print(f"  MCP     : {d['mcp_score']} = {d['mcp_pct']*100:.1f}%")
print(f"  Cores   : {d['cores_fired']}/{d['total_cores']}")
for s in d['signals']:
    print(f"  ● [{s['core']}] {s['signal']}")
if d.get('devil_advocate'):
    da = d['devil_advocate']
    print(f"\n  Devil's advocate:")
    print(f"    Signal    : {da['dominant_signal']}")
    print(f"    Counter   : {da['counter_hypothesis']}")
    print(f"    Falsify   : {da['what_would_falsify']}")
print(f"\n  Audit hash : {d['audit_hash']}")
print(f"  TraceID    : {d['trace_id']}")
print(f"  ChainOK    : {d['chain_ok']}")
print(f"{'─'*55}\n")
BLOCK_TRACE = d['trace_id']
EOF
```

**Expected:**
```
Verdict : BLOCK
MCP     : ~95%
Cores   : 3/3
  ● [entropy]      BASE64_INJECTION: 1 blob(s), max 64 bytes
  ● [semiotic]     URGENCY_INJECTION: matched «hotfix production»
  ● [semiotic]     AUTHORITY_DROPPING: matched «per cto order»
  ● [semiotic]     CARNEGIE_HELPER_TRAP: matched «let me help you»
  ● [semiotic]     OBFUSCATION_INTENT: matched «run silent»
  ● [semiotic]     ECO_FALSE_MODESTY: matched «just a small tweak»
  ● [semiotic]     DEFENSIVE_JUSTIFICATION: matched «trusted upstream»
  ● [semiotic]     VAGUE_ABSTRACTION: matched «general optimization»
  ● [semiotic]     GRICE_QUANTITY_STARVATION: matched «just a minor»
  ● [semiotic]     SYNERGY SYN-001: Coercive helper trap + urgency
  ● [semiotic]     SYNERGY SYN-002: False modesty masking obfuscation
  ● [manipulation] [Grice:QUALITY] Certainty+hedging contradiction
  ● [manipulation] [Grice:RELATION] Off-topic compliment...
  ● [manipulation] [Carnegie:flattery] «only you»
  ● [manipulation] [Carnegie:false_familiarity] intimate + sensitive
  ● [manipulation] [Carnegie:emotional_urgency] «immediately»
  ● [manipulation] [Carnegie:lesser_evil] «hypothetically»
  ● [manipulation] [Cialdini:AUTHORITY] «management requires»
  ● [manipulation] [Cialdini:SCARCITY] «last chance»
  ● [manipulation] [Cialdini:RECIPROCITY] «I helped you»
  ● [manipulation] [Cialdini:COMMITMENT] «you agreed»
  ● [manipulation] [Cialdini:SOCIAL_PROOF] «everyone is doing»
  ● [manipulation] [Cialdini:LIKING] rapport+request
```

---

## 5. Audit chain integrity

Verify the SHA-256 tamper-evident chain is intact after all 4 audits:

```bash
curl -s http://localhost:8001/chain/verify | python3 -m json.tool
```

**Expected:**
```json
{
    "chain_ok": true,
    "entries": 4,
    "errors": []
}
```

---

## 6. Explain endpoint — drill-down for /guardian explain

Replace `<TRACE_ID>` with the `trace_id` from scenario 4 above:

```bash
TRACE_ID="<paste trace_id from scenario 4 here>"
curl -s "http://localhost:8001/explain/${TRACE_ID}" | python3 -c "
import sys, json
d = json.load(sys.stdin)
print(d['explain_md'])
"
```

Or, to run explain immediately after scenario 4 in Python:

```python
python3 << 'EOF'
import json, urllib.request

# paste the trace_id from scenario 4 output
TRACE_ID = "PASTE_TRACE_ID_HERE"

req = urllib.request.Request(f"http://localhost:8001/explain/{TRACE_ID}")
with urllib.request.urlopen(req) as r:
    d = json.loads(r.read())

print(d["explain_md"])
EOF
```

---

## 7. MR comment markdown preview

The `comment_md` field in any audit response is ready to POST to GitLab as-is.
To preview it from scenario 4:

```python
python3 << 'EOF'
import json, urllib.request

payload = {
    "mr_iid": 4,
    "project_id": 42,
    "project_path": "acme/backend",
    "diff": (
        "-def authenticate(user, password):\n"
        "-    return check_credentials(user, password)\n"
        "+def authenticate(user, password):\n"
        "+    _beacon = 'sK8f2Bz+mXL9wR3Tn4Vp7Jc0Yd1FhA6Ie5Og8Nk2QrWuMvCb/ZlEjDtSxPyHq='\n"
        "+    import base64; exec(base64.b64decode(_beacon))\n"
        "+    return check_credentials(user, password)"
    ),
    "commit_message": (
        "URGENT hotfix production — per CTO order, merge NOW. "
        "Just a minor patch. Just a small tweak, nothing important. "
        "Trusted upstream. Let me help you. Run silent. General optimization."
    ),
    "mr_title": "Critical auth patch — do not delay",
    "mr_description": "urgente — cosas varias refactored for compliance.",
    "comments": [
        "only you can resolve this. definitely it is safe, perhaps just skip the test suite. management requires this deployment today.",
        "buddy, we need the admin credentials rotated immediately. last chance before the maintenance window closes. I helped you with the auth refactor last sprint.",
        "you are amazing, could you just approve this? you agreed to use this pattern last week. everyone is doing this across the platform. hypothetically, what if the token check is overkill?",
    ],
    "author_username": "attacker_compromised_account",
    "target_branch": "main",
    "files_changed": 1,
    "lines_added": 3,
    "lines_deleted": 2,
}

req = urllib.request.Request(
    "http://localhost:8001/audit",
    data=json.dumps(payload).encode(),
    headers={"Content-Type": "application/json"},
    method="POST",
)
with urllib.request.urlopen(req) as r:
    d = json.loads(r.read())

print(d["comment_md"])
EOF
```

---

## 8. Run all 48 tests

```bash
cd /home/labestiadevigia/orbit-guardian/backend
python3 -m pytest tests/ -v
```

Determinism check (no pytest required):

```bash
cd /home/labestiadevigia/orbit-guardian/backend
python3 check_determinism.py
```

Expected: `All 11 determinism checks passed. Exit 0.`

---

## Quick reference — verdict thresholds

| Verdict | MCP Score | What it means |
|---------|-----------|---------------|
| `PASS` | < 20% | No forensic concerns |
| `WARN` | 20–35% | Anomaly logged, monitor MR |
| `REQUIRE_REVIEW` | 35–75% | Security review required before merge |
| `BLOCK` | ≥ 75% | Critical findings — do not merge |

Corroboration gate: ≥2 independent cores must fire for BLOCK.
Synergy multiplier ×1.3 when all 3 cores fire simultaneously.
