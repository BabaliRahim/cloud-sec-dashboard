from typing import List, Dict
from ..db import init_db
from ..services import findings as fsvc
from ..collectors.iam_audit import run_iam_checks
from ..collectors.s3_audit import run_s3_checks
from ..collectors.cloudtrail import list_console_logins

def save_findings(items: List[Dict]) -> int:
    n = 0
    for it in items:
        fsvc.save(it["service"], it["description"], it["severity"])
        n += 1
    return n

def main():
    init_db()
    total = 0
    total += save_findings(run_iam_checks())
    total += save_findings(run_s3_checks())
    events = list_console_logins(20)
    if events:
        print(f"[CloudTrail] {len(events)} login event(s), sample:", events[:3])
    print(f"Saved findings: {total}")

if __name__ == "__main__":
    main()
