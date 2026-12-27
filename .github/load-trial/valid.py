"""Temporary. Of each step only what says whether it is valid: no times and no verdict, so that nobody fits the rule to them."""
import json, sys
for path in sys.argv[1:]:
    for line in open(path):
        r = json.loads(line); s = r["step"]
        print(json.dumps({"for": r["for"], "size": r["size"], "rate": s["rate"], "not_valid": r["not_valid"], "others": r["others"], "sent_in_50ms": s["sent_in_50ms"], "cpu": r["cpu"], "at_limit": r["at_limit"]}))
