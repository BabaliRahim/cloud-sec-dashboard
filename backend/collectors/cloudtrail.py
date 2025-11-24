from typing import List, Dict
from ..aws_clients import get_client
# pylint: disable=broad-except
def list_console_logins(max_results: int = 50) -> List[Dict]:
    ct = get_client("cloudtrail")
    out: List[Dict] = []
    try:
        resp = ct.lookup_events(
            LookupAttributes=[{"AttributeKey":"EventName","AttributeValue":"ConsoleLogin"}],
            MaxResults=max_results
        )
        for e in resp.get("Events", []):
            out.append({"user": e.get("Username","unknown"),
                        "time": str(e.get("EventTime")),
                        "event_id": e.get("EventId")})
    except Exception:
        pass
    return out
