"""PAXCORE4 Gate: local policy enforcement for a synthetic case register."""
import contextlib
import json
import re
import sqlite3
import threading
import time
from pathlib import Path

POLICY = "example-close/v1"
FRESH_SECONDS = 300
ROLES = frozenset({"agent", "work", "review", "auditor"})
SCHEMA = """
CREATE TABLE meta (version INTEGER NOT NULL);
INSERT INTO meta VALUES (3);
CREATE TABLE cases (id TEXT PRIMARY KEY, asset TEXT NOT NULL);
CREATE TABLE evidence (
  source TEXT NOT NULL, event TEXT NOT NULL, case_id TEXT NOT NULL REFERENCES cases(id),
  asset TEXT NOT NULL, observed INTEGER NOT NULL, state TEXT NOT NULL,
  PRIMARY KEY(source,event)
);
CREATE INDEX evidence_case_time ON evidence(source,case_id,observed DESC);
CREATE TABLE decisions (
  seq INTEGER PRIMARY KEY, op TEXT UNIQUE NOT NULL, snapshot TEXT NOT NULL, result TEXT NOT NULL
);
CREATE TABLE closures (
  case_id TEXT PRIMARY KEY REFERENCES cases(id), op TEXT UNIQUE NOT NULL REFERENCES decisions(op),
  asset TEXT NOT NULL, at INTEGER NOT NULL
);
"""

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)

def object_pairs(pairs):
    value = {}
    for k, v in pairs:
        if k in value:
            raise ValueError("duplicate JSON key")
        value[k] = v
    return value

def parse(raw):
    return json.loads(raw.decode("utf-8", "strict"), object_pairs_hook=object_pairs)

def ident(value):
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", value)

def fields(data, *names):
    return isinstance(data, dict) and set(data) == set(names)

def decision(status, reason):
    return {"decision": status, "reason": reason}

def evaluate(s):
    """No network, clock or write access. Historical rules must remain versioned."""
    if s["policy"] != POLICY:
        return decision("UNKNOWN", "UNSUPPORTED_POLICY_VERSION")
    if s["action"] != "close_case":
        return decision("DENY", "ACTION_NOT_ALLOWED")
    if s["case_asset"] is None:
        return decision("DENY", "UNKNOWN_CASE")
    if s["case_asset"] != s["asset"]:
        return decision("DENY", "CASE_ASSET_MISMATCH")
    if s["closed"]:
        return decision("DENY", "ALREADY_CLOSED")
    for role in ("work", "review"):
        proof = s["evidence"].get(role)
        if proof is None:
            return decision("DENY", "MISSING_EVIDENCE:" + role)
        age = s["at"] - proof["observed"]
        if age < 0:
            return decision("DENY", "FUTURE_EVIDENCE:" + role)
        if age > FRESH_SECONDS:
            return decision("DENY", "STALE_EVIDENCE:" + role)
        if proof["asset"] != s["asset"]:
            return decision("DENY", "CONFLICTING_ASSET:" + role)
        if proof["state"] != "confirmed":
            return decision("DENY", "WITHDRAWN_EVIDENCE:" + role)
    return decision("ALLOW", "EVIDENCE_AGREES")

def initialize(path, cases, *, external_decisions=False):
    path = Path(path)
    if (not isinstance(cases, dict) or not cases
            or not all(ident(k) and ident(v) for k,v in cases.items())):
        raise ValueError("expected nonempty case-to-asset mapping")
    with path.open("xb"):
        path.chmod(0o600)
    with contextlib.closing(sqlite3.connect(path)) as db, db:
        db.executescript("PRAGMA journal_mode=DELETE; PRAGMA foreign_keys=ON;" + SCHEMA)
        if external_decisions:
            db.execute("UPDATE meta SET version=4")
        db.executemany("INSERT INTO cases VALUES (?,?)", sorted(cases.items()))

def migrate(path):
    """Offline schema change: rebuild evidence without changing original rowids."""
    uri = Path(path).resolve().as_uri() + "?mode=rw"
    with contextlib.closing(sqlite3.connect(uri, uri=True)) as db:
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA synchronous=FULL")
        db.execute("BEGIN EXCLUSIVE")
        with db:
            versions = [r[0] for r in db.execute("SELECT version FROM meta")]
            if versions in ([3], [4]):
                return
            if versions not in ([1], [2]):
                raise ValueError("unsupported schema")
            db.execute("ALTER TABLE evidence RENAME TO evidence_before_r3")
            db.execute("""CREATE TABLE evidence (
              source TEXT NOT NULL, event TEXT NOT NULL,
              case_id TEXT NOT NULL REFERENCES cases(id), asset TEXT NOT NULL,
              observed INTEGER NOT NULL, state TEXT NOT NULL, PRIMARY KEY(source,event)
            )""")
            db.execute("INSERT INTO evidence(rowid,source,event,case_id,asset,observed,state) SELECT rowid,* FROM evidence_before_r3")
            db.execute("DROP TABLE evidence_before_r3")
            db.execute("CREATE INDEX evidence_case_time ON evidence(source,case_id,observed DESC)")
            db.execute("UPDATE meta SET version=?", (versions[0]+2,))


def latest_evidence(db, case_id, through):
    proofs = {}
    for source in ("work", "review"):
        row = db.execute("""SELECT event,asset,observed,state FROM evidence
            WHERE source=? AND case_id=? AND rowid<=?
            ORDER BY observed DESC, (state='withdrawn') DESC, rowid DESC LIMIT 1""",
            (source, case_id, through)).fetchone()
        if row is not None:
            proofs[source] = dict(row)
    return proofs


def expected_result(snapshot, external):
    result = dict(evaluate(snapshot), op=snapshot["op"], effect="none")
    if result["decision"] == "ALLOW":
        if external and snapshot.get("external_read_only"):
            # A policy match is useful for evaluation, not permission for another store.
            result.update(decision="UNKNOWN", reason="EXTERNAL_AUTHORITY_REQUIRED",
                          advisory="EVIDENCE_AGREES")
        elif external:
            # Reconcile pre-r3 historical rows; this path never issues a new grant.
            result["authorization"] = "external_case_close"
            result["valid_until"] = min(snapshot["at"] + 2, *(
                p["observed"] + FRESH_SECONDS for p in snapshot["evidence"].values()))
        else:
            result["effect"] = "case_closed"
    return result


class Gate:
    def __init__(self, path, clock=None, *, reuse_writer=False, external_decisions=False):
        self.path = Path(path).resolve()
        self.clock = clock or (lambda: int(time.time()))
        self._reuse_writer = reuse_writer
        self._external_decisions = external_decisions
        self._writer = None
        self._writer_identity = None
        self._writer_unsafe = False
        self._writer_thread = None

    def close(self):
        """Close the optional single-service-thread writer."""
        if self._writer is not None:
            db = self._writer
            db.close()
            self._writer = None

    def _current_identity(self):
        info = self.path.stat()
        return info.st_dev, info.st_ino

    @contextlib.contextmanager
    def _database(self, mode):
        uri = self.path.as_uri()+"?mode="+mode
        if not self._reuse_writer:
            with contextlib.closing(sqlite3.connect(uri, uri=True, timeout=5)) as db:
                yield db
            return
        if self._writer_unsafe:
            raise OSError("writer disabled; restart after verifying the database")
        ident_before = self._current_identity()
        if self._writer_identity is not None and ident_before != self._writer_identity:
            self._writer_unsafe = True
            raise OSError("database file identity changed")
        if mode == "ro":
            with contextlib.closing(sqlite3.connect(uri, uri=True, timeout=5)) as db:
                yield db
            return
        current_thread = threading.get_ident()
        if self._writer is None:
            db = sqlite3.connect(uri, uri=True, timeout=5)
            try:
                if self._current_identity() != ident_before:
                    self._writer_unsafe = True
                    raise OSError("database file identity changed while connecting")
            except Exception:
                db.close()
                raise
            try:
                db.execute("PRAGMA foreign_keys=ON")
                db.execute("PRAGMA synchronous=FULL")
            except sqlite3.Error:
                db.close()
                raise
            self._writer = db
            self._writer_identity = ident_before
            self._writer_thread = current_thread
        if current_thread != self._writer_thread:
            raise OSError("retained writer has a different owner thread")
        db = self._writer
        try:
            yield db
        finally:
            if db.in_transaction:
                try:
                    db.rollback()
                except sqlite3.Error:
                    self._writer_unsafe = True
                    raise

    def dispatch(self, role, request):
        if not isinstance(request, dict):
            return decision("DENY", "INVALID_REQUEST")
        kind = request.get("kind")
        if not isinstance(kind, str) or (role, kind) not in {
            ("work", "evidence"), ("review", "evidence"),
            ("agent", "propose"), ("auditor", "inspect")
        }:
            return decision("DENY", "ROLE_NOT_ALLOWED")
        try:
            mode = "ro" if kind == "inspect" else "rw"
            with self._database(mode) as db:
                db.row_factory = sqlite3.Row
                if not self._reuse_writer or mode == "ro":
                    db.execute("PRAGMA foreign_keys=ON")
                    if mode == "rw":
                        db.execute("PRAGMA synchronous=FULL")
                db.execute("BEGIN" if mode == "ro" else "BEGIN IMMEDIATE")
                with db:
                    versions = [r[0] for r in db.execute("SELECT version FROM meta")]
                    new = 4 if self._external_decisions else 3
                    if versions == [new - 2] and kind != "inspect":
                        return decision("UNKNOWN", "STORE_REQUIRES_OFFLINE_MIGRATION")
                    if versions not in ([new], [new - 2]):
                        return decision("UNKNOWN", "UNSUPPORTED_STORE_VERSION")
                    if kind == "evidence":
                        result = self._evidence(db, role, request)
                    elif kind == "propose":
                        result = self._propose(db, request)
                    else:
                        result = self._inspect(db, request)
                return result  # Send outcome only after commit.
        except (sqlite3.Error, OSError, ValueError, KeyError, TypeError, OverflowError):
            # UNKNOWN never grants permission. Retry the same operation ID to resolve it.
            return decision("UNKNOWN", "STORE_OR_CLOCK_UNAVAILABLE")

    def _now(self):
        now = self.clock()
        if type(now) is not int or not 0 <= now <= 2**63-1:
            raise ValueError("unusable clock")
        return now

    def _evidence(self, db, source, r):
        if not (fields(r,"kind","event","case","asset","observed","state")
                and all(ident(r[k]) for k in ("event","case","asset"))
                and r["state"] in ("confirmed","withdrawn")
                and type(r["observed"]) is int and 0 <= r["observed"] <= self._now()):
            return decision("DENY", "INVALID_EVIDENCE")
        if not db.execute("SELECT 1 FROM cases WHERE id=?", (r["case"],)).fetchone():
            return decision("DENY", "UNKNOWN_CASE")
        values = (source,r["event"],r["case"],r["asset"],r["observed"],r["state"])
        old = db.execute("SELECT * FROM evidence WHERE source=? AND event=?", values[:2]).fetchone()
        if old:
            return {"recorded": True, "replayed": True} if tuple(old)==values else decision("DENY","EVENT_ID_CONFLICT")
        last = db.execute("""SELECT observed,state FROM evidence WHERE source=? AND case_id=?
           ORDER BY observed DESC, (state='withdrawn') DESC, rowid DESC LIMIT 1""",
           (source, r["case"])).fetchone()
        if last is not None:
            # A withdrawal can supersede a tie, but a tie can never re-confirm it.
            tie_withdraw = (r["observed"] == last["observed"]
                            and r["state"] == "withdrawn" and last["state"] == "confirmed")
            if r["observed"] <= last["observed"] and not tie_withdraw:
                return decision("DENY", "EVIDENCE_NOT_NEWER")
        db.execute("INSERT INTO evidence VALUES (?,?,?,?,?,?)", values)
        return {"recorded": True, "replayed": False}

    def _propose(self, db, r):
        keys = ("op","case","asset","action")
        if not fields(r,"kind",*keys) or not all(ident(r[k]) for k in keys):
            return decision("DENY", "INVALID_PROPOSAL")
        intent = {k:r[k] for k in keys}
        old = db.execute("SELECT snapshot,result FROM decisions WHERE op=?", (r["op"],)).fetchone()
        if old:
            if any(json.loads(old["snapshot"])[k] != r[k] for k in keys):
                return decision("DENY", "OPERATION_ID_CONFLICT")
            return {"historical": json.loads(old["result"]), "replayed": True}
        case = db.execute("SELECT asset FROM cases WHERE id=?", (r["case"],)).fetchone()
        closed = db.execute("SELECT 1 FROM closures WHERE case_id=?", (r["case"],)).fetchone()
        through = db.execute("SELECT coalesce(max(rowid), 0) FROM evidence").fetchone()[0]
        proofs = latest_evidence(db, r["case"], through)
        snapshot = dict(intent, policy=POLICY, at=self._now(), evidence=proofs,
                        case_asset=case["asset"] if case else None, closed=bool(closed),
                        evidence_through=through, external_read_only=self._external_decisions)
        result = expected_result(snapshot, self._external_decisions)
        db.execute("INSERT INTO decisions(op,snapshot,result) VALUES (?,?,?)",
                   (r["op"],canonical(snapshot),canonical(result)))
        if result["effect"] == "case_closed":
            db.execute("INSERT INTO closures VALUES (?,?,?,?)",
                       (r["case"],r["op"],r["asset"],snapshot["at"]))
        return result

    def _inspect(self, db, r):
        if not fields(r,"kind","op") or not ident(r["op"]):
            return decision("DENY", "INVALID_INSPECTION")
        row = db.execute("SELECT snapshot,result FROM decisions WHERE op=?", (r["op"],)).fetchone()
        effect = db.execute("SELECT case_id,asset,at FROM closures WHERE op=?", (r["op"],)).fetchone()
        if not row:
            return ({"found": False, "orphan_closure": True, "effect_matches": False,
                     "closure": dict(effect)} if effect else {"found": False})
        s, result = json.loads(row["snapshot"]), json.loads(row["result"])
        fresh = expected_result(s, self._external_decisions)
        expected = (s["case"], s["asset"], s["at"]) if fresh["effect"] == "case_closed" else None
        through = s.get("evidence_through")
        history = through is not None
        if history:
            evidence_matches = latest_evidence(db, s["case"], through) == s["evidence"]
        else:
            # Old decisions lack a journal cursor: compare the rows actually cited only.
            evidence_matches = True
            for source, proof in s["evidence"].items():
                evidence = db.execute("""SELECT event,asset,observed,state FROM evidence
                    WHERE source=? AND case_id=? AND event=?""",
                    (source, s["case"], proof["event"])).fetchone()
                if evidence is None or dict(evidence) != proof:
                    evidence_matches = False
        now_through = db.execute("SELECT coalesce(max(rowid), 0) FROM evidence").fetchone()[0]
        current = latest_evidence(db, s["case"], now_through)
        return {"found": True, "snapshot": s, "result": result, "current_evidence": current,
                "replay_matches": s["op"] == r["op"] and s["policy"] == POLICY and result == fresh,
                "evidence_matches": evidence_matches, "historical_selection_checked": history,
                "effect_matches": (tuple(effect) if effect else None) == expected,
                "closure": dict(effect) if effect else None}
