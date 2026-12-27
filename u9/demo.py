import json
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path
from u9.app import AppGate, init_app

def require(condition, message):
    if not condition:
        raise RuntimeError("U9 verification failed: " + message)

def read_store(path):
    with closing(sqlite3.connect(path.as_uri()+"?mode=ro",uri=True)) as conn:
        return tuple(conn.execute(q).fetchall() for q in (
            "SELECT id,closed_by FROM app_cases ORDER BY id",
            "SELECT op,result FROM app_attempts ORDER BY op",
        ))

def main():
    with tempfile.TemporaryDirectory() as td:
        db = Path(td) / "demo.sqlite"
        init_app(db, {"withdrawn-case":"asset","control-case":"asset"})
        app = AppGate(db, clock=lambda:1000)
        def dispatch(role, **request):
            return app.dispatch(role, request)

        for case in ("withdrawn-case","control-case"):
            for role in ("work","review"):
                receipt = dispatch(role,kind="evidence",case=case,asset="asset",
                                   event=case+"-"+role,observed=1000,state="confirmed")
                require(receipt.get("recorded") is True,"evidence was not recorded")
            request = dict(case=case,asset="asset",op=case+"-op",action="close_case")
            before = read_store(db)
            preview = dispatch("agent",kind="propose",**request)
            require(preview.get("decision")=="ALLOW" and preview.get("purpose")=="preview_only"
                    and preview.get("effect")=="none","expected preliminary ALLOW")
            require(read_store(db)==before,"preview changed the application or execution audit")
            revoked = case=="withdrawn-case"
            if revoked:
                receipt = dispatch("review",kind="evidence",case=case,asset="asset",
                                   event=case+"-withdraw",observed=1000,state="withdrawn")
                require(receipt.get("recorded") is True,"withdrawal was not recorded")
            result = dispatch("agent",kind="apply",**request)
            if revoked:
                require(result.get("decision")=="DENY" and result.get("reason")=="WITHDRAWN_EVIDENCE:review"
                        and result.get("effect")=="none","revoked case did not return the expected denial")
            else:
                require(result.get("decision")=="ALLOW" and result.get("effect")=="application_case_closed",
                        "control case did not return an application effect")
            after = read_store(db)
            require(dict(after[0]).get(case)==(None if revoked else request["op"]),"application readback mismatch")
            require(len(after[1])==len(before[1])+1,"missing or duplicate execution audit row")
            require(json.loads(dict(after[1])[request["op"]])==result,"stored execution receipt mismatch")
            again = dispatch("agent",kind="apply",**request)
            require(again=={"historical":result,"replayed":True},"wrong historical receipt")
            require(read_store(db)==after,"retry changed application data or audit")
            audit = dispatch("auditor",kind="inspect",op=request["op"])
            require(all(audit.get(k) is True for k in ("replay_matches","evidence_matches","effect_matches")),
                    "audit evidence does not match")
            print(json.dumps({"case":case,"preview":preview,"apply":result,"same_op":again,
                              "application_effect":audit["effect"]},sort_keys=True))
        require(read_store(db)[0]==[("control-case","control-case-op"),("withdrawn-case",None)],
                "incorrect final application state")
        print("PASS: 0 writes for revoked case; 1 write for control case; 0 duplicate writes.")

if __name__ == "__main__":
    main()
