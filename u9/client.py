"""Explicit U9 client: a historical receipt has the original verdict's exit code."""
import argparse
import json
from gate import fields, ident
from gate_cli import call

def normalize(reply, op, kind):
    def unknown():
        return 3, dict(decision="UNKNOWN",reason="UNVERIFIED_RESPONSE",op=op,replayed=False)
    if kind not in ("propose","apply") or not ident(op) or not isinstance(reply,dict):
        return unknown()
    replayed = fields(reply,"historical","replayed") and reply["replayed"] is True
    result = reply["historical"] if replayed else reply
    if not isinstance(result,dict):
        return unknown()
    reason = result.get("reason")
    if not isinstance(reason,str) or not ident(reason.replace(":","-")):
        return unknown()
    verdict = result.get("decision")
    basic = fields(result,"decision","reason")
    correlated = fields(result,"decision","reason","op","effect") and result["op"]==op
    preview = (fields(result,"decision","reason","op","effect","purpose")
               and result["op"]==op and result["purpose"]=="preview_only"
               and result["effect"]=="none")
    valid = ((verdict=="ALLOW" and
              ((kind=="propose" and preview) or
               (kind=="apply" and correlated and result["effect"]=="application_case_closed")))
             or (verdict=="DENY" and ((basic and not replayed) or (correlated and result["effect"]=="none")))
             or (verdict=="UNKNOWN" and ((basic and not replayed) or (correlated and result["effect"]=="none"))))
    if not valid:
        return unknown()
    return {"ALLOW":0,"DENY":2,"UNKNOWN":3}[verdict], dict(result,op=op,replayed=replayed)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("socket")
    p.add_argument("kind",choices=["propose","apply"])
    for arg in ("op","case","asset"):
        p.add_argument(arg)
    a=p.parse_args()
    if not all(ident(v) for v in (a.op,a.case,a.asset)):
        p.error("op, case and asset must be valid identifiers")
    code, result=normalize(call(a.socket,dict(kind=a.kind,op=a.op,case=a.case,
                          asset=a.asset,action="close_case")),a.op,a.kind)
    print(json.dumps(result,sort_keys=True))
    return code

if __name__=="__main__":
    raise SystemExit(main())
