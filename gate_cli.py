"""Linux local socket adapter. Each permitted UID gets exactly one role."""
import argparse
import contextlib
import json
import os
import socket
import socketserver
import stat
import struct
from pathlib import Path
from concurrent.futures import Future, ThreadPoolExecutor
import itertools
import queue
import threading
import time
from gate import Gate, ROLES, canonical, decision, initialize, migrate, parse

MAX = 8192
READ_SECONDS = 2
CONTROL_ROLES = frozenset({"work", "review"})

def frame(line):
    if not line.endswith(b"\n") or len(line) > MAX:
        raise ValueError("invalid frame")
    return parse(line)

def peer_uid(sock):
    return struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                                              struct.calcsize("3i")))[1]


def read_before_deadline(sock):
    """Limit bytes and total elapsed time, not just inactivity between reads."""
    end = time.monotonic() + READ_SECONDS
    line = bytearray()
    while len(line) <= MAX:
        left = end - time.monotonic()
        if left <= 0:
            raise TimeoutError
        sock.settimeout(left)
        chunk = sock.recv(MAX + 1 - len(line))
        if not chunk:
            break
        line.extend(chunk)
        if b"\n" in chunk:
            if not line.endswith(b"\n") or line.count(b"\n") != 1:
                raise ValueError("multiple frames")
            break
    return bytes(line)


class Dispatcher:
    """One mutation thread; priority for evidence already admitted on a role lane."""
    def __init__(self, gate):
        self.gate = gate
        self.jobs = queue.PriorityQueue(maxsize=32)
        self.sequence = itertools.count()
        self.worker = threading.Thread(target=self.run, name="pax-db")
        self.worker.start()

    def run(self):
        try:
            while True:
                _, _, work = self.jobs.get()
                if work is None:
                    return
                role, request, future = work
                try:
                    future.set_result(self.gate.dispatch(role, request))
                except Exception as exc:
                    future.set_exception(exc)
        finally:
            self.gate.close()

    def dispatch(self, role, request):
        if role == "auditor":
            return self.gate.dispatch(role, request)
        f = Future()
        self.jobs.put((0 if role in CONTROL_ROLES else 1, next(self.sequence), (role, request, f)))
        return f.result()

    def close(self):
        self.jobs.put((2, next(self.sequence), None))
        self.worker.join()


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(READ_SECONDS)
        try:
            role = self.server.roles.get(peer_uid(self.request))
            # Ordinary denied requests are drained within a fixed budget. Their
            # parser and reader resources are separate from the authorized control roles.
            line = (read_before_deadline(self.request) if isinstance(self.request, socket.socket)
                    else self.rfile.readline(MAX+1))
            self.request.settimeout(READ_SECONDS)
            if role is None:
                result = decision("DENY","UNKNOWN_PEER")
            elif role not in getattr(self.server, "allowed_roles", ROLES):
                result = decision("DENY","WRONG_ROLE_LANE")
            else:
                result = self.server.gate.dispatch(role, frame(line))
            self.wfile.write(canonical(result).encode()+b"\n")
        except (ValueError, UnicodeError, RecursionError):
            with contextlib.suppress(OSError):
                self.wfile.write(b'{"decision":"DENY","reason":"INVALID_FRAME"}\n')
        except OSError:
            pass


class BoundedListener(socketserver.UnixStreamServer):
    def __init__(self, path, roles, allowed_roles, dispatcher):
        self.roles = roles
        self.allowed_roles = allowed_roles
        self.gate = dispatcher
        self.lanes = {}
        try:
            super().__init__(str(path), Handler)
            for role in (*sorted(allowed_roles), None):
                limit = 8 if role == "agent" else 2
                self.lanes[role] = (ThreadPoolExecutor(limit, thread_name_prefix=f"pax-{role}"),
                                    threading.BoundedSemaphore(limit))
        except Exception:
            self.server_close()
            raise

    def process_request(self, request, address):
        try:
            role = self.roles.get(peer_uid(request))
        except OSError:
            self.shutdown_request(request)
            return
        pool, available = self.lanes.get(role, self.lanes[None])
        if not available.acquire(blocking=False):
            # Saturation cannot grant permission and no additional job is queued.
            self.shutdown_request(request)
            return
        pool.submit(self.run_request, request, address, available)

    def run_request(self, request, address, available):
        try:
            self.finish_request(request, address)
        except Exception:
            self.handle_error(request, address)
        finally:
            self.shutdown_request(request)
            available.release()

    def server_close(self):
        super().server_close()
        for pool, _ in self.lanes.values():
            pool.shutdown(wait=True)


def socket_parent(path):
    parent = path.parent.resolve()
    if parent.stat().st_uid != os.getuid() or parent.stat().st_mode & 0o022:
        raise ValueError("socket parent must be service-owned and not writable by others")


def service_db(db):
    db = Path(db)
    if ((not stat.S_ISREG(db.lstat().st_mode)) or db.stat().st_uid!=os.getuid()
            or stat.S_IMODE(db.stat().st_mode)!=0o600
            or db.parent.resolve().stat().st_uid!=os.getuid()
            or stat.S_IMODE(db.parent.resolve().stat().st_mode)!=0o700):
        raise ValueError("put service-owned DB 0600 in service-owned directory 0700")
    return db


def serve(path, db, role_config, *, reuse_writer=False, socket_queue=5, external_decisions=False,
          control_socket=None, control_group=None, gate_class=Gate):
    if not hasattr(socket,"SO_PEERCRED"):
        raise ValueError("requires Linux peer credentials")
    if os.geteuid() == 0:
        raise ValueError("Gate service must not run as root (effective UID 0)")
    if not isinstance(role_config,dict) or set(role_config)!=ROLES:
        raise ValueError("assign agent, work, review and auditor UIDs")
    uids = tuple(role_config.values())
    if (any(type(u) is not int or not 0 < u < 2**31 or u==os.getuid() for u in uids)
            or len(set(uids))!=len(ROLES)):
        raise ValueError("roles need distinct non-root UIDs, separate from gate service")
    db = service_db(db)
    path = Path(path)
    socket_parent(path)
    protected = Path(control_socket) if control_socket is not None else None
    if (protected is None) != (control_group is None):
        raise ValueError("configure both control socket and dedicated control group")
    if protected is not None:
        if path.resolve() == protected.resolve():
            raise ValueError("the two socket paths must be distinct")
        if type(control_group) is not int or not 0 < control_group < 2**31:
            raise ValueError("positive control group ID required")
        socket_parent(protected)
    if socket_queue not in (5, 64):
        raise ValueError("supported Unix socket queues: 5 or 64")

    class Listener(BoundedListener):
        request_queue_size = socket_queue

    roles = {v:k for k,v in role_config.items()}
    gate = gate_class(db, reuse_writer=reuse_writer, external_decisions=external_decisions)
    dispatcher = Dispatcher(gate)
    bound = []
    try:
        with contextlib.ExitStack() as stack:
            regular = ROLES if protected is None else ROLES - CONTROL_ROLES
            old = os.umask(0o077)
            try:
                server = stack.enter_context(Listener(path, roles, regular, dispatcher))
                bound.append(path)
                if protected is not None:
                    control = stack.enter_context(Listener(protected, roles, CONTROL_ROLES, dispatcher))
                    bound.append(protected)
                    os.chown(protected, -1, control_group)
                    protected.chmod(0o660)
            finally:
                os.umask(old)
            path.chmod(0o666)
            if protected is not None:
                control_loop = threading.Thread(target=control.serve_forever, name="pax-control")
                control_loop.start()
                stack.callback(control_loop.join)
                stack.callback(control.shutdown)
            server.serve_forever()
    finally:
        for bound_path in bound:
            bound_path.unlink(missing_ok=True)
        dispatcher.close()

def call(path, request):
    try:
        raw = canonical(request).encode()+b"\n"
        if len(raw)>MAX:
            return decision("DENY","INVALID_FRAME")
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as sock:
            sock.settimeout(4)
            sock.connect(str(path))
            sock.sendall(raw)
            with sock.makefile("rb") as f:
                response = f.readline(65537)
        if not response.endswith(b"\n") or len(response)>65536:
            raise ValueError("invalid response")
        return parse(response)
    except (OSError, ValueError):
        return decision("UNKNOWN","GATE_UNREACHABLE_OR_NO_RECEIPT")

def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="tool",required=True)
    init = sub.add_parser("init"); init.add_argument("db"); init.add_argument("cases")
    run = sub.add_parser("serve"); run.add_argument("socket"); run.add_argument("db"); run.add_argument("roles"); run.add_argument("--reuse-sqlite-writer", action="store_true", help="retain one writer in this serial local service (experimental)"); run.add_argument("--socket-queue", type=int, choices=(5,64), default=5)
    run.add_argument("--control-socket"); run.add_argument("--control-group", type=int)
    migration = sub.add_parser("migrate"); migration.add_argument("db")
    for parser in (init,run): parser.add_argument("--external-decisions", action="store_true")
    send = sub.add_parser("request"); send.add_argument("socket"); send.add_argument("json")
    a = p.parse_args()
    if a.tool=="init":
        initialize(a.db,parse(Path(a.cases).read_bytes()),external_decisions=a.external_decisions)
    elif a.tool=="migrate":
        migrate(service_db(a.db))
    elif a.tool=="serve":
        with contextlib.suppress(KeyboardInterrupt):
            serve(a.socket,a.db,parse(Path(a.roles).read_bytes()),reuse_writer=a.reuse_sqlite_writer,socket_queue=a.socket_queue,external_decisions=a.external_decisions,
                  control_socket=a.control_socket,control_group=a.control_group)
    else:
        result = call(a.socket, parse(a.json.encode()))
        print(json.dumps(result,indent=2))
        if result.get("decision") in {"DENY","UNKNOWN"}:
            p.exit(2 if result["decision"]=="DENY" else 3)

if __name__=="__main__":
    main()
