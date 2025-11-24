from typing import Dict, Any
RULES: Dict[str, Any] = {
    "old_key_days": 90,         # IAM access keys for more than 90 days
    "s3_public_allowed": False  # Public bucket is not allowed
}
