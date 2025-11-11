from typing import List, Dict
from ..aws_clients import get_client
from .rules import RULES

def check_public_buckets() -> List[str]:
    s3 = get_client("s3")
    public: List[str] = []
    for b in s3.list_buckets().get("Buckets", []):
        name = b["Name"]
        try:
            status = s3.get_bucket_policy_status(Bucket=name)
            if status.get("PolicyStatus", {}).get("IsPublic"):
                public.append(name); continue
        except Exception:
            pass
        try:
            acl = s3.get_bucket_acl(Bucket=name)
            for g in acl.get("Grants", []):
                uri = g.get("Grantee", {}).get("URI","")
                if "AllUsers" in uri or "AuthenticatedUsers" in uri:
                    public.append(name); break
        except Exception:
            pass
    return sorted(set(public))

def run_s3_checks() -> List[Dict]:
    findings: List[Dict] = []
    try:
        for b in check_public_buckets():
            sev = "Critical" if not RULES["s3_public_allowed"] else "Low"
            findings.append({"service":"S3","severity":sev,"description":f"Public bucket detected: {b}"})
    except Exception as e:
        findings.append({"service":"S3","severity":"Low","description":f"S3 audit failed: {e}"})
    return findings
