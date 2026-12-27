import contextlib
from concurrent.futures import ThreadPoolExecutor
import sqlite3
import subprocess
import sys
from u9.client import normalize
import tempfile
import unittest
from pathlib import Path
from gate import Gate, initialize
from u9.app import AppGate, init_app

class ApplicationTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)/"app.db"
        init_app(self.path, {"case":"asset"})
        self.now = 1000
        self.gate = self.service()

    def service(self):
        return AppGate(self.path, clock=lambda:self.now)

    def evidence(self, role, state="confirmed", now=1000):
        r = self.gate.dispatch(role,dict(kind="evidence",event=f"{role}-{state}-{now}",
                case="case",asset="asset",observed=now,state=state))
        self.assertTrue(r.get("recorded"), r)

    def intent(self, kind, op="op1", role="agent", **changes):
        req = dict(kind=kind,op=op,case="case",asset="asset",action="close_case")
        req.update(changes)
        return self.gate.dispatch(role,req)

    def ready(self):
        for role in ("work","review"):
            self.evidence(role)
        self.assertEqual(self.intent("propose")["purpose"], "preview_only")
        self.assertEqual(self.count(), (0,0))

    def count(self):
        with contextlib.closing(sqlite3.connect(self.path)) as db:
            return tuple(db.execute(q).fetchone()[0] for q in (
                "SELECT count(*) FROM app_cases WHERE closed_by IS NOT NULL",
                "SELECT count(*) FROM app_attempts"))

    def audit(self):
        a = self.gate.dispatch("auditor",{"kind":"inspect","op":"op1"})
        self.assertTrue(a["replay_matches"], a)
        self.assertTrue(a["effect_matches"], a)
        self.assertTrue(a["evidence_matches"], a)
        return a

    def test_same_tick_withdrawal_after_preview(self):
        self.ready()
        self.evidence("review","withdrawn")
        self.assertEqual(self.intent("apply")["reason"],"WITHDRAWN_EVIDENCE:review")
        self.assertEqual(self.count(),(0,1))
        a=self.audit()
        self.assertEqual(a["preview"]["decision"],"ALLOW")
        self.assertIsNone(a["effect"])

    def test_fresh_apply_replay_and_later_withdrawal(self):
        self.ready()
        reply=self.intent("apply")
        self.assertEqual(reply["effect"],"application_case_closed")
        self.assertEqual(self.count(),(1,1))
        self.evidence("review","withdrawn")
        self.gate=self.service()
        self.assertEqual(self.intent("apply"),{"historical":reply,"replayed":True})
        self.assertEqual(self.intent("apply",asset="other")["reason"],"OPERATION_ID_CONFLICT")
        self.assertEqual(self.intent("propose","op2")["reason"],"ALREADY_CLOSED")
        self.assertEqual(self.count(),(1,1))
        self.assertEqual(self.audit()["effect"]["closed_by"],"op1")

    def test_reconfirm_does_not_restore_old_preview(self):
        self.ready()
        self.evidence("review","withdrawn")
        self.now=1001
        self.evidence("review",now=self.now)
        self.assertEqual(self.intent("apply")["reason"],"PREVIEW_EVIDENCE_CHANGED")
        self.assertEqual(self.count(),(0,1))
        self.audit()

    def test_stale_evidence(self):
        self.ready()
        self.now+=301
        self.assertEqual(self.intent("apply")["reason"],"STALE_EVIDENCE:work")
        self.assertEqual(self.count(),(0,1))
        self.audit()

    def test_missing_preview_invalid_intent_and_role(self):
        self.assertEqual(self.intent("apply")["reason"],"PREVIEW_REQUIRED")
        self.assertEqual(self.intent("apply",role="review")["reason"],"ROLE_NOT_ALLOWED")
        self.assertEqual(self.intent("propose", action="other")["reason"],"ACTION_NOT_ALLOWED")
        self.assertEqual(self.intent("apply", action="other")["reason"],"PREVIEW_NOT_ALLOWED")
        self.assertEqual(self.count(),(0,0))

    def test_store_version_is_mutually_exclusive(self):
        old=Path(self.tmp.name)/"old.db"
        initialize(old,{"case":"asset"})
        req=dict(kind="propose",op="other",case="case",asset="asset",action="close_case")
        self.assertEqual(AppGate(old).dispatch("agent",req)["reason"],"UNSUPPORTED_STORE_VERSION")
        self.assertEqual(Gate(self.path).dispatch("agent",req)["reason"],"UNSUPPORTED_STORE_VERSION")
        self.assertEqual(Gate(self.path,external_decisions=True).dispatch("agent",req)["reason"],"UNSUPPORTED_STORE_VERSION")
        self.assertEqual(self.count(),(0,0))

    def test_two_proposals_same_case_concurrent_apply(self):
        self.ready()
        self.assertEqual(self.intent("propose","op2")["decision"],"ALLOW")
        with ThreadPoolExecutor(2) as workers:
            a,b = list(workers.map(lambda op:self.intent("apply",op),("op1","op2")))
        self.assertEqual({r["decision"] for r in (a,b)},{"ALLOW","DENY"})
        self.assertIn("ALREADY_CLOSED",{r["reason"] for r in (a,b)})
        self.assertEqual(self.count(),(1,2))

    def test_clock_failure(self):
        self.ready()
        self.now=None
        self.assertEqual(self.intent("apply")["decision"],"UNKNOWN")
        self.assertEqual(self.count(),(0,0))

    def test_rollback_before_effect_commit(self):
        self.ready()
        with contextlib.closing(sqlite3.connect(self.path)) as db, db:
            db.execute("""CREATE TRIGGER test_abort BEFORE UPDATE ON app_cases
                          BEGIN SELECT RAISE(ABORT,'controlled application write failure'); END""")
        self.assertEqual(self.intent("apply")["decision"],"UNKNOWN")
        self.assertEqual(self.count(),(0,0))
        with contextlib.closing(sqlite3.connect(self.path)) as db, db:
            db.execute("DROP TRIGGER test_abort")
        self.assertEqual(self.intent("apply")["effect"],"application_case_closed")
        self.audit()

    def test_audit_write_failure_prevents_application_effect(self):
        self.ready()
        with contextlib.closing(sqlite3.connect(self.path)) as db, db:
            db.execute("""CREATE TRIGGER test_abort BEFORE INSERT ON app_attempts
                          BEGIN SELECT RAISE(ABORT,'controlled audit write failure'); END""")
        self.assertEqual(self.intent("apply")["decision"],"UNKNOWN")
        self.assertEqual(self.count(),(0,0))

class ClientAndDemoTest(unittest.TestCase):
    def test_optimized_demo_also_checks_effects(self):
        clean = subprocess.check_output([sys.executable,"-B","-m","u9.demo"],text=True)
        optimized = subprocess.check_output([sys.executable,"-B","-O","-m","u9.demo"],text=True)
        self.assertEqual(clean,optimized)
        self.assertIn("PASS: 0 writes for revoked case; 1 write for control case",optimized)

    def test_optimized_demo_cannot_pass_without_evidence(self):
        source = """from u9 import demo
class EmptyEvidence(demo.AppGate):
    def dispatch(self, role, request):
        if request["kind"] == "evidence":
            return {"recorded": False}
        return super().dispatch(role, request)
demo.AppGate = EmptyEvidence
demo.main()
"""
        failed = subprocess.run([sys.executable,"-B","-O","-c",source],capture_output=True,text=True)
        self.assertNotEqual(failed.returncode,0)
        self.assertNotIn("PASS:",failed.stdout)
        self.assertIn("evidence was not recorded",failed.stderr)

    def test_cli_exit_status_tracks_valid_replayed_verdict(self):
        verdicts = [("ALLOW","EVIDENCE_AGREES","application_case_closed",0),
                    ("DENY","WITHDRAWN_EVIDENCE:review","none",2),
                    ("UNKNOWN","UNSUPPORTED_POLICY_VERSION","none",3)]
        for verdict,reason,effect,code in verdicts:
            r = dict(decision=verdict,reason=reason,effect=effect,op="same")
            for response, replayed in ((r, False), (dict(historical=r,replayed=True), True)):
                with self.subTest(verdict=verdict,replayed=replayed):
                    self.assertEqual(normalize(response,"same","apply"),(code,dict(r,replayed=replayed)))

if __name__ == "__main__":
    unittest.main()
