#!/usr/bin/env bash
set -euo pipefail
if ! [[ ${CI:-} = true && ${GITHUB_ACTIONS:-} = true && ${RUNNER_ENVIRONMENT:-} = github-hosted && "${RUNNER_OS:-}" = Linux ]]; then
 echo "This integration test requires a GitHub-hosted Linux Actions runner." >&2
 exit 1
fi
root=$(mktemp -d /tmp/pax-u9-XXXXXX)
tag=${root##*-}; tag=${tag,,}
owner=u9o$tag; agent=u9a$tag; work=u9w$tag; review=u9r$tag; auditor=u9i$tag; group=u9g$tag
roles=()
as() { sudo -n -u "$1" -- "${@:2}"; }
stop() {
 sudo -n pkill -TERM -u "$owner" 2>/dev/null || true
 if [[ -n ${pid:-} ]]; then wait "$pid" || true; fi
}
cleanup() {
 stop
 for role in "${roles[@]}"; do sudo -n userdel "$role" 2>/dev/null || true; done
 sudo -n groupdel "$group" 2>/dev/null || true
 sudo -n rm -rf -- "$root"
}
trap cleanup EXIT
sudo -n groupadd "$group"
for user in "$owner" "$agent" "$work" "$review" "$auditor"; do
 sudo -n useradd -M -s /usr/sbin/nologin "$user"; roles+=("$user")
done
for user in "$owner" "$work" "$review"; do sudo -n usermod -a -G "$group" "$user"; done
chmod 0755 "$root"
install -d -m 0755 "$root/code"
install -m 0644 gate.py gate_cli.py u9/app.py u9/client.py "$root/code"
sudo -n install -d -o "$owner" -m 0700 "$root/store"
sudo -n install -d -o "$owner" -m 0755 "$root/socket"
printf '{"A":"asset","B":"asset"}\n' > "$root/cases"
printf '{"agent":%s,"work":%s,"review":%s,"auditor":%s}\n' "$(id -u "$agent")" "$(id -u "$work")" "$(id -u "$review")" "$(id -u "$auditor")" > "$root/roles"
chmod 0644 "$root/cases" "$root/roles"
db=$root/store/app.sqlite; lane=$root/socket/app.sock; ctrl=$root/socket/control.sock
gid=$(getent group "$group" | cut -d: -f3)
cli=$root/code/gate_cli.py
as "$owner" python3 -B "$root/code/app.py" init --db "$db" --cases "$root/cases"
start() {
 as "$owner" rm -f "$lane" "$ctrl"
 as "$owner" python3 -B "$root/code/app.py" serve --db "$db" --socket "$lane" --roles "$root/roles" --control-socket "$ctrl" --control-group "$gid" >"$root/server.log" 2>&1 &
 pid=$!
 for _ in {1..100}; do
   if [[ -S "$lane" && -S "$ctrl" && $(stat -c %a "$lane") = 666 && $(stat -c %a "$ctrl") = 660 ]]; then return; fi
   kill -0 "$pid" 2>/dev/null || break
   sleep .05
 done
 cat "$root/server.log"; exit 1
}
expect() {
 local user="$1" sock="$2" req="$3" code="$4" needle="$5" out rc=0
 out=$(as "$user" python3 -B "$cli" request "$sock" "$req") || rc=$?
 [[ "$code" = "$rc" ]] && grep -F -- "$needle" <<<"$out" >/dev/null || { echo "$out"; cat "$root/server.log"; exit 1; }
}
stamp=$(date +%s)
ev() { printf '{"kind":"evidence","case":"%s","asset":"asset","event":"%s","observed":%s,"state":"%s"}' "$1" "$2" "$stamp" "$3"; }
expect_u9() {
 local kind="$1" op="$2" case="$3" code="$4" needle="$5" out rc=0
 out=$(as "$agent" python3 -B "$root/code/client.py" "$lane" "$kind" "$op" "$case" asset) || rc=$?
 [[ "$code" = "$rc" ]] && grep -F -- "$needle" <<<"$out" >/dev/null || { echo "$out"; cat "$root/server.log"; exit 1; }
}
start
as "$agent" test ! -r "$db"
as "$agent" test ! -w "$db"
as "$agent" test ! -w "$ctrl"
for case in A B; do
 expect "$work" "$ctrl" "$(ev "$case" "work-$case" confirmed)" 0 '"recorded": true'
 expect "$review" "$ctrl" "$(ev "$case" "review-$case" confirmed)" 0 '"recorded": true'
done
expect_u9 propose synthetic-A A 0 '"purpose": "preview_only"'
expect "$review" "$ctrl" "$(ev A withdraw-A withdrawn)" 0 '"recorded": true'
expect_u9 apply synthetic-A A 2 'WITHDRAWN_EVIDENCE:review'
expect "$auditor" "$lane" '{"kind":"inspect","op":"synthetic-A"}' 0 '"effect_matches": true'
expect_u9 propose synthetic-B B 0 '"purpose": "preview_only"'
expect_u9 apply synthetic-B B 0 '"effect": "application_case_closed"'
stop
start
expect_u9 apply synthetic-A A 2 '"replayed": true'
expect_u9 apply synthetic-B B 0 '"replayed": true'
expect "$auditor" "$lane" '{"kind":"inspect","op":"synthetic-B"}' 0 '"effect_matches": true'
as "$owner" python3 -B - "$db" <<'PY'
import sqlite3, sys
from pathlib import Path
with sqlite3.connect(Path(sys.argv[1]).as_uri()+"?mode=ro",uri=True) as db:
 if db.execute("SELECT id,closed_by FROM app_cases ORDER BY id").fetchall()!=[("A",None),("B","synthetic-B")]:
  raise RuntimeError("wrong application state")
 if db.execute("SELECT count(*) FROM app_attempts").fetchone()!=(2,):
  raise RuntimeError("missing or duplicate application audit rows")
 if db.execute("SELECT count(*) FROM closures").fetchone()!=(0,):
  raise RuntimeError("legacy store was used")
print("U9_LINUX=PASS; revoked_app_writes=0; allowed_app_writes=1; restart_duplicate_writes=0; replayed_deny_exit=2")
PY
