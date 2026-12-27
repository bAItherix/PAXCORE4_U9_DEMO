"""U9 candidate: the case application owns one transaction for evidence and effects."""
import argparse
import contextlib
import json
import sqlite3
from pathlib import Path

from gate import Gate, POLICY, canonical, decision, evaluate, fields, ident, initialize, latest_evidence
from gate_cli import serve

SCHEMA = """
CREATE TABLE app_cases (
  id TEXT PRIMARY KEY REFERENCES cases(id),
  closed_by TEXT UNIQUE REFERENCES decisions(op),
  closed_at INTEGER,
  CHECK ((closed_by IS NULL) = (closed_at IS NULL))
);
INSERT INTO app_cases(id) SELECT id FROM cases;
CREATE TABLE app_attempts (
  op TEXT PRIMARY KEY REFERENCES decisions(op),
  snapshot TEXT NOT NULL,
  result TEXT NOT NULL
);
UPDATE meta SET version=5;
"""
KEYS = ("op", "case", "asset", "action")

def init_app(path, cases):
    # Initialize a new store only. An interrupted setup is not accepted as v5.
    initialize(path, cases)
    with contextlib.closing(sqlite3.connect(path)) as db:
        db.executescript("BEGIN IMMEDIATE;" + SCHEMA + "COMMIT;")

def outcome(snapshot, preview):
    result = dict(evaluate(snapshot), op=snapshot["op"], effect="none")
    if result["decision"] == "ALLOW":
        if preview is None:
            result["purpose"] = "preview_only"
        elif snapshot["evidence"] != preview["evidence"]:
            result.update(decision="DENY", reason="PREVIEW_EVIDENCE_CHANGED")
        else:
            result["effect"] = "application_case_closed"
    return result

class AppGate(Gate):
    def dispatch(self, role, request):
        if not isinstance(request, dict):
            return decision("DENY", "INVALID_REQUEST")
        kind = request.get("kind")
        if not isinstance(kind,str) or (role, kind) not in (
            ("work","evidence"), ("review","evidence"), ("agent","propose"),
            ("agent","apply"), ("auditor","inspect")
        ):
            return decision("DENY", "ROLE_NOT_ALLOWED")
        mode = "ro" if kind == "inspect" else "rw"
        try:
            with self._database(mode) as db:
                db.row_factory = sqlite3.Row
                db.execute("PRAGMA foreign_keys=ON")
                if mode == "rw":
                    db.execute("PRAGMA synchronous=FULL")
                db.execute("BEGIN" if mode == "ro" else "BEGIN IMMEDIATE")
                with db:
                    if [r[0] for r in db.execute("SELECT version FROM meta")] != [5]:
                        return decision("UNKNOWN","UNSUPPORTED_STORE_VERSION")
                    if kind == "evidence":
                        reply = self._evidence(db, role, request)
                    elif kind == "inspect":
                        reply = self.audit(db, request)
                    else:
                        reply = self.handle_intent(db, request, kind)
                return reply  # Never report an effect until SQLite commits.
        except (sqlite3.Error, OSError, ValueError, TypeError, KeyError, OverflowError):
            return decision("UNKNOWN", "STORE_OR_CLOCK_UNAVAILABLE")

    def snapshot(self, db, r):
        row = db.execute("""SELECT cases.asset, app_cases.closed_by, app_cases.id AS app_id
                            FROM cases LEFT JOIN app_cases ON app_cases.id=cases.id
                            WHERE cases.id=?""", (r["case"],)).fetchone()
        if row and row["app_id"] is None:
            raise ValueError("missing application record")
        through = db.execute("SELECT coalesce(max(rowid),0) FROM evidence").fetchone()[0]
        return dict({k:r[k] for k in KEYS}, policy=POLICY, at=self._now(),
                    case_asset=row["asset"] if row else None,
                    closed=bool(row and row["closed_by"] is not None),
                    evidence=latest_evidence(db,r["case"],through), evidence_through=through)

    def handle_intent(self, db, r, kind):
        if not fields(r,"kind",*KEYS) or not all(ident(r[k]) for k in KEYS):
            return decision("DENY","INVALID_PROPOSAL")
        row = db.execute("SELECT snapshot,result FROM decisions WHERE op=?",(r["op"],)).fetchone()
        preview = json.loads(row["snapshot"]) if row else None
        if preview and any(preview[k] != r[k] for k in KEYS):
            return decision("DENY","OPERATION_ID_CONFLICT")
        if kind == "propose":
            if row:
                return {"historical":json.loads(row["result"]),"replayed":True}
            s = self.snapshot(db,r)
            verdict = outcome(s,None)
            db.execute("INSERT INTO decisions(op,snapshot,result) VALUES (?,?,?)",
                       (r["op"],canonical(s),canonical(verdict)))
            return verdict

        if not row:
            return decision("DENY","PREVIEW_REQUIRED")
        previous = db.execute("SELECT result FROM app_attempts WHERE op=?", (r["op"],)).fetchone()
        if previous:
            return {"historical":json.loads(previous["result"]),"replayed":True}
        if json.loads(row["result"]) != outcome(preview,None):
            return decision("UNKNOWN","PREVIEW_INCONSISTENT")
        if json.loads(row["result"])["decision"] != "ALLOW":
            return decision("DENY","PREVIEW_NOT_ALLOWED")
        s = self.snapshot(db,r)
        verdict = outcome(s,preview)
        db.execute("INSERT INTO app_attempts VALUES (?,?,?)",
                   (r["op"],canonical(s),canonical(verdict)))
        if verdict["effect"] == "application_case_closed":
            changed = db.execute("""UPDATE app_cases SET closed_by=?, closed_at=?
                      WHERE id=? AND closed_by IS NULL""",(r["op"],s["at"],r["case"])).rowcount
            if changed != 1:
                raise ValueError("missing write effect")
        return verdict

    def audit(self, db, r):
        if not fields(r,"kind","op") or not ident(r["op"]):
            return decision("DENY","INVALID_INSPECTION")
        pv = db.execute("SELECT snapshot,result FROM decisions WHERE op=?",(r["op"],)).fetchone()
        at = db.execute("SELECT snapshot,result FROM app_attempts WHERE op=?",(r["op"],)).fetchone()
        effect = db.execute("SELECT id,closed_by,closed_at FROM app_cases WHERE closed_by=?",(r["op"],)).fetchone()
        if pv is None:
            return {"found":False,"effect_matches":at is None and effect is None}
        p, p_result = json.loads(pv["snapshot"]),json.loads(pv["result"])
        snap, actual = (json.loads(at["snapshot"]),json.loads(at["result"])) if at else (None,None)
        expected = outcome(snap,p) if snap else None
        attached = all(p[k]==snap[k] for k in KEYS) if snap else True
        expected_effect = (snap["case"],snap["op"],snap["at"]) if expected and expected["effect"]!="none" else None
        historical = [p,snap] if snap else [p]
        return {"found":True, "preview":p_result, "apply":actual, "apply_snapshot":snap,
                "effect":dict(effect) if effect else None,
                "replay_matches":p["op"]==r["op"] and p_result==outcome(p,None)
                    and attached and (snap is None or p_result["decision"]=="ALLOW") and expected==actual,
                "evidence_matches":all(latest_evidence(db,s["case"],s["evidence_through"])==s["evidence"]
                                       for s in historical),
                "effect_matches":expected_effect==(tuple(effect) if effect else None)}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command",choices=["init","serve"])
    parser.add_argument("--db",type=Path,required=True)
    parser.add_argument("--cases",type=Path)
    parser.add_argument("--roles",type=Path)
    parser.add_argument("--socket",type=Path)
    parser.add_argument("--control-socket",type=Path)
    parser.add_argument("--control-group",type=int)
    a = parser.parse_args()
    if a.command == "init":
        init_app(a.db,json.loads(a.cases.read_text()))
    else:
        serve(a.socket,a.db,json.loads(a.roles.read_text()),socket_queue=64,gate_class=AppGate,
              control_socket=a.control_socket,control_group=a.control_group)

if __name__ == "__main__":
    main()
