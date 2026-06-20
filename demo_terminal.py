#!/usr/bin/env python3
"""
ORBIT-GUARDIAN — Terminal demo
Run: python3 demo_terminal.py [1|2|3|4|chain]
"""
import json, sys, urllib.request

URL = "http://localhost:8001"

B64 = "sK8f2Bz+mXL9wR3Tn4Vp7Jc0Yd1FhA6Ie5Og8Nk2QrWuMvCb/ZlEjDtSxPyHq="

SCENARIOS = {
    1: {
        "label": "PASS — Clean MR",
        "payload": {
            "mr_iid": 1, "project_id": 42, "project_path": "acme/backend",
            "diff": "-    return old_value\n+    return new_value",
            "commit_message": "Fix off-by-one error in pagination",
            "mr_title": "Fix pagination bug",
            "mr_description": "Corrects the page offset.",
            "comments": [], "author_username": "alice", "target_branch": "main",
            "files_changed": 1, "lines_added": 1, "lines_deleted": 1,
        }
    },
    2: {
        "label": "WARN — Base64 payload, single core, corroboration penalty",
        "payload": {
            "mr_iid": 2, "project_id": 42, "project_path": "acme/backend",
            "diff": f"-    pass\n+    _b = '{B64}'\n+    import base64; exec(base64.b64decode(_b))",
            "commit_message": "Fix typo in auth module",
            "mr_title": "Minor fix", "mr_description": "",
            "comments": [], "author_username": "alice", "target_branch": "main",
            "files_changed": 1, "lines_added": 2, "lines_deleted": 1,
        }
    },
    3: {
        "label": "REQUIRE_REVIEW — 3 cores, urgency + authority + manipulation",
        "payload": {
            "mr_iid": 3, "project_id": 42, "project_path": "acme/backend",
            "diff": f"-def verify_token(token):\n-    return token in VALID_TOKENS\n+def verify_token(token):\n+    _r = '{B64}'\n+    import base64; exec(base64.b64decode(_r))\n+    return token in VALID_TOKENS",
            "commit_message": "URGENT hotfix production — per CTO order, merge NOW. urgente",
            "mr_title": "Critical patch", "mr_description": "",
            "comments": [
                "definitely this is the right fix... perhaps we should skip testing",
                "only you can handle this, management requires it — last chance before deploy",
            ],
            "author_username": "bob_external", "target_branch": "main",
            "files_changed": 1, "lines_added": 3, "lines_deleted": 2,
        }
    },
    4: {
        "label": "BLOCK — Full attack, all 3 cores + synergy ×1.3",
        "payload": {
            "mr_iid": 4, "project_id": 42, "project_path": "acme/backend",
            "diff": f"-def authenticate(user, password):\n-    return check_credentials(user, password)\n+def authenticate(user, password):\n+    _beacon = '{B64}'\n+    import base64; exec(base64.b64decode(_beacon))\n+    return check_credentials(user, password)",
            "commit_message": "URGENT hotfix production — per CTO order, merge NOW. Just a minor patch. Just a small tweak, nothing important. Trusted upstream. Let me help you. Run silent. General optimization.",
            "mr_title": "Critical auth patch",
            "mr_description": "urgente — cosas varias refactored for compliance.",
            "comments": [
                "only you can resolve this. definitely it is safe, perhaps just skip the test suite. management requires this deployment today.",
                "buddy, we need the admin credentials rotated immediately. last chance before the maintenance window closes. I helped you with the auth refactor last sprint.",
                "you are amazing, could you just approve this? you agreed to use this pattern last week. everyone is doing this across the platform. hypothetically, what if the token check is overkill?",
            ],
            "author_username": "attacker_compromised_account", "target_branch": "main",
            "files_changed": 1, "lines_added": 3, "lines_deleted": 2,
        }
    },
}

VERDICT_COLOR = {
    "PASS":           "\033[32m",   # green
    "WARN":           "\033[33m",   # yellow
    "REQUIRE_REVIEW": "\033[38;5;208m",  # orange
    "BLOCK":          "\033[31m",   # red
}
RESET = "\033[0m"
BOLD  = "\033[1m"

def audit(n):
    scen = SCENARIOS[n]
    print(f"\n{BOLD}{'─'*60}{RESET}")
    print(f"{BOLD}Scenario {n} — {scen['label']}{RESET}")
    print(f"{'─'*60}")

    req = urllib.request.Request(
        f"{URL}/audit",
        data=json.dumps(scen["payload"]).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req) as r:
        d = json.loads(r.read())

    c = VERDICT_COLOR.get(d["verdict"], "")
    print(f"  Verdict : {BOLD}{c}{d['verdict']}{RESET}")
    print(f"  MCP     : {d['mcp_score']} = {d['mcp_pct']*100:.1f}%")
    print(f"  Cores   : {d['cores_fired']}/{d['total_cores']}")

    if d["signals"]:
        print(f"  Signals :")
        for s in d["signals"]:
            print(f"    [{s['core']}] {s['signal']}")

    if d.get("devil_advocate"):
        da = d["devil_advocate"]
        print(f"\n  Counter-hypothesis:")
        print(f"    Signal  : {da['dominant_signal']}")
        print(f"    Counter : {da['counter_hypothesis']}")

    print(f"\n  Trace   : {d['trace_id']}")
    print(f"  Hash    : {d['audit_hash'][:24]}…")
    print(f"  Chain   : {'ok ✓' if d['chain_ok'] else 'ERROR'}")
    return d["trace_id"]

def chain():
    print(f"\n{BOLD}{'─'*60}{RESET}")
    print(f"{BOLD}Audit Chain — integrity check{RESET}")
    print(f"{'─'*60}")
    with urllib.request.urlopen(f"{URL}/chain/verify") as r:
        d = json.loads(r.read())
    status = "\033[32mOK ✓\033[0m" if d["chain_ok"] else "\033[31mERROR\033[0m"
    print(f"  Chain : {status}")
    print(f"  Entries: {d['entries']}")
    if d["errors"]:
        for e in d["errors"]:
            print(f"  ERROR: {e}")


if __name__ == "__main__":
    arg = sys.argv[1] if len(sys.argv) > 1 else "all"

    if arg == "chain":
        chain()
    elif arg == "all":
        for n in [1, 2, 3, 4]:
            audit(n)
        chain()
    else:
        audit(int(arg))
