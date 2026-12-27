"""Both commit orders; explicit SQLite lock probe, not a transport test."""
import contextlib
import sqlite3
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from u9.app import AppGate, init_app


class CommitOrderTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "app.sqlite"
        init_app(self.path, {"case": "asset"})
        self.normal = AppGate(self.path, clock=lambda: 1000)
        self.intent = dict(op="op1", case="case", asset="asset", action="close_case")
        for role in ("work", "review"):
            receipt = self.normal.dispatch(role, dict(kind="evidence", event=role+"-proof",
                case="case", asset="asset", observed=1000, state="confirmed"))
            self.assertTrue(receipt.get("recorded"), receipt)
        preview = self.normal.dispatch("agent", dict(kind="propose", **self.intent))
        self.assertEqual((preview.get("decision"), preview.get("purpose")), ("ALLOW","preview_only"))
        self.assertEqual(self.contents()[0], [("case", None)])

    def send(self, app, kind):
        if kind == "apply":
            return app.dispatch("agent", dict(kind="apply", **self.intent))
        return app.dispatch("review", dict(kind="evidence", event="withdraw-1",
            case="case", asset="asset", observed=1000, state="withdrawn"))

    def contents(self):
        with contextlib.closing(sqlite3.connect(self.path.as_uri()+"?mode=ro", uri=True)) as db:
            return (db.execute("SELECT id, closed_by FROM app_cases").fetchall(),
                    db.execute("SELECT op FROM app_attempts").fetchall(),
                    db.execute("SELECT event FROM evidence WHERE state='withdrawn'").fetchall())

    def run_order(self, first, second):
        in_transaction, release = threading.Event(), threading.Event()

        def held_clock():
            in_transaction.set()
            if not release.wait(8):
                raise RuntimeError("first transaction was not released")
            return 1000

        first_app = AppGate(self.path, clock=held_clock)
        with ThreadPoolExecutor(2) as executor:
            pending = executor.submit(self.send, first_app, first)
            try:
                self.assertTrue(in_transaction.wait(4), "first writer did not reach the hold point")
                with contextlib.closing(sqlite3.connect(self.path, timeout=0)) as probe:
                    with self.assertRaises(sqlite3.OperationalError) as caught:
                        probe.execute("BEGIN IMMEDIATE")
                    err = caught.exception
                    if hasattr(err,"sqlite_errorcode"):
                        self.assertEqual(err.sqlite_errorcode, sqlite3.SQLITE_BUSY)
                    else:
                        # Python 3.10's sqlite3 exception does not expose the numeric code.
                        self.assertEqual(str(err),"database is locked")
                following = executor.submit(self.send, self.normal, second)
            finally:
                release.set()
            earlier = pending.result(timeout=8)
            later = following.result(timeout=8)
        return earlier, later

    def test_withdrawal_commits_first(self):
        earlier, later = self.run_order("withdraw", "apply")
        self.assertTrue(earlier.get("recorded"), earlier)
        self.assertEqual((later.get("decision"),later.get("reason")),
                         ("DENY","WITHDRAWN_EVIDENCE:review"))
        self.assertEqual(self.contents(), ([("case",None)],[("op1",)],[("withdraw-1",)]))

    def test_apply_commits_first(self):
        earlier, later = self.run_order("apply", "withdraw")
        self.assertEqual(earlier.get("effect"),"application_case_closed")
        self.assertTrue(later.get("recorded"), later)
        expected = ([("case","op1")],[("op1",)],[("withdraw-1",)])
        self.assertEqual(self.contents(), expected)
        self.assertEqual(self.send(self.normal,"apply"),dict(historical=earlier,replayed=True))
        self.assertEqual(self.contents(), expected)
