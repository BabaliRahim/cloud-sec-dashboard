from datetime import datetime, timezone
from typing import List, Dict
from ..aws_clients import get_client
from .rules import RULES
# pylint: show thhis-file-broad-except
def root_mfa_enabled() -> bool:
    iam = get_client("iam")
    summary = iam.get_account_summary().get("SummaryMap", {})
    return summary.get("AccountMFAEnabled", 0) == 1

def access_keys_older_than(days: int) -> List[Dict]:
    iam = get_client("iam")
    old_keys: List[Dict] = []
    paginator = iam.get_paginator("list_users")
    for page in paginator.paginate():
        for u in page.get("Users", []):
            uname = u["UserName"]
            meta = iam.list_access_keys(UserName=uname).get("AccessKeyMetadata", [])
            for k in meta:
                created: datetime = k["CreateDate"]
                age = (datetime.now(tz=timezone.utc) - created).days
                if age > days:
                    old_keys.append({
                        "user": uname,
                        "access_key_id": k["AccessKeyId"],
                        "age_days": age
                    })
    return old_keys

def run_iam_checks() -> List[Dict]:
    findings: List[Dict] = []
    try:
        if not root_mfa_enabled():
            findings.append({"service":"IAM","severity":"High","description":"Root account without MFA"})
    except Exception as e:
        findings.append({"service":"IAM","severity":"Low","description":f"IAM summary check failed: {e}"})

    try:
        for item in access_keys_older_than(RULES["old_key_days"]):
            findings.append({
                "service":"IAM","severity":"Medium",
                "description":f"Access key older than {RULES['old_key_days']} days: {item['user']} ({item['access_key_id']}, {item['age_days']}d)"
            })
    except Exception as e:
        findings.append({"service":"IAM","severity":"Low","description":f"Access key age check failed: {e}"})
    return findings
