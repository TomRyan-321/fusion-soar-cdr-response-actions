import json

# Trims the CloudTrail event for the LLM and the case. One rule applies in both variants: a response
# action can itself raise a detection (attaching AWSDenyAll fires "admin policy attached to role"),
# so skip anything CrowdStrike's response role did. The deterministic variant also inserts
# route_table.py below, which gives API calls with one obvious response a fixed answer, no LLM call.
LONG = 600  # longer request values (policy documents) are cut to this many characters

e = json.loads(r'''${Trigger.Detection.FCS.RawEvent}''')
ui = e.get("userIdentity") or {}
caller = ui.get("arn") or ""
region = e.get("awsRegion") or "us-east-1"


def trim(value):
    if isinstance(value, dict):
        return {k: trim(v) for k, v in value.items() if v not in (None, "", [], {})}
    if isinstance(value, list):
        return [trim(v) for v in value]
    if isinstance(value, str) and len(value) > LONG:
        return value[:LONG] + "…"
    return value


trimmed = {"eventName": e.get("eventName"), "eventSource": e.get("eventSource"), "awsRegion": e.get("awsRegion"),
           "sourceIPAddress": e.get("sourceIPAddress"), "userAgent": e.get("userAgent"), "errorCode": e.get("errorCode"),
           "userIdentity": {k: ui.get(k) for k in ("type", "arn", "userName", "accessKeyId") if ui.get(k)},
           "requestParameters": e.get("requestParameters"), "responseElements": e.get("responseElements")}
event = json.dumps(trim(trimmed), separators=(",", ":"), ensure_ascii=False)

# route: table (fixed response below), llm (Charlotte AI picks) or skip (no case).
route, action, target, detail, port, auto, check = "llm", "", "", "", 0, "no", ""
# __TABLE__
if "CrowdStrikeAutomatedResponse" in caller:
    route, action, target, detail, port, auto, check = "skip", "", "", "", 0, "no", "made by the CrowdStrike response role"
fields = [route, action, target or "", detail or "", port or 0, region, auto, check]
print("|".join(str(f).replace("|", "") for f in fields) + "#EVENT#" + event, end="")
