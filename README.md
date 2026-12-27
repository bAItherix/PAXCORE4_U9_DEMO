# PAXCORE4 U9 Demo

AITHERIX RESEARCH · Standalone reference application

U9 is the project's check that an external application enforces policy at its write boundary. The Gate 01 status is the project's overall deployment-readiness decision: **NO-GO**. This reference is for synthetic tests, not deployment. Only the files in this standalone repository are released under Apache-2.0. This is not the full PAXCORE4 system.

## Reproduce the core result

Verify the release files first with `sha256sum -c SHA256SUMS`. This checks file integrity, not provenance or authorship.

Tested on Linux with Python 3.10 or newer. Native Windows is not supported; macOS has not been verified. No package installation, API key, model, or customer data is required.

```sh
python3 -B -m u9.demo
python3 -B -O -m u9.demo
python3 -B -m unittest -v u9.test_app u9.test_commit_order
```

Both demo commands should end with: `PASS: 0 writes for revoked case; 1 write for control case; 0 duplicate writes.`

1. **Propose.** Two roles record matching evidence in the test register. The agent proposes a case closure. `ALLOW / preview_only` creates a preview, not an application write or a credential.
2. **Apply.** The application rechecks the same operation and current evidence under its write transaction. The demo withdraws the review evidence for case A before `apply`. A stays open; the control case B closes once. The demo reads back the actual application and audit tables before it can report PASS.
3. **Retry.** The same operation and intent return the original recorded execution result without writing again. At the socket the replay envelope is `{"historical": {…}, "replayed": true}`. The U9 client returns the original verdict as top-level JSON plus `replayed`.

A withdrawal takes effect when it is **accepted and committed**. At the same observation time it supersedes confirmation. An older `observed` value is rejected as `EVIDENCE_NOT_NEWER`; a rejected withdrawal does not take effect. A committed withdrawal does not undo an earlier committed application write.

## CLI and integration test

For an already configured U9 service, use `python3 -m u9.client SOCKET propose OP CASE ASSET` or replace `propose` with `apply`. CLI exit codes: `0` = validated ALLOW (a preview is still not an effect), `2` = DENY, `3` = UNKNOWN or unverified response. Those codes apply to both fresh and replayed results. Invalid arguments also exit 2, but there is no JSON verdict because no request was sent. The older `gate_cli.py request` is not the U9 proposal/apply client and retains its original compatibility behaviour.

The offline demo calls the application directly and does **not** verify Linux identity isolation. The included GitHub Actions workflow runs `u9/run-linux.sh` on a GitHub-hosted Linux runner, with temporary separate UID roles, Unix sockets and readback. That script deliberately refuses to run outside that environment. Use the local commands above for the portable portion.

## Files and limits

- `gate.py`: one policy, `example-close/v1`, plus base evidence handling. The inherited `Gate._propose` path and its `closures` table are legacy local Gate logic, not used to execute U9.
- `gate_cli.py`: Unix socket transport and OS role identification; its legacy CLI is unchanged.
- `u9/app.py`: U9 service, application store (`app_cases`) and execution audit (`app_attempts`).
- `u9/client.py`: U9-only proposal/apply CLI. `u9/demo.py`, `u9/test_app.py`, and `u9/run-linux.sh`: offline demo and tests.

A withdrawal is committed in its own transaction. Apply reads committed evidence and writes its audit record and any application effect in a single transaction in the application-owned SQLite database. The commit order determines the effect, not the order in which requests were sent. This does not establish the same guarantees for independent databases, arbitrary connectors, physical power loss, a compromised administrator, or production. This package does not demonstrate correctness with two live models. It uses only synthetic structured proposals. The commit-order tests cover both orders and verify that a third connection encounters an active SQLite writer lock in each case. They do not test whether the second application request waited on that lock, the dispatcher or priority queue, Unix sockets, UID isolation, or an external database.

## License

This standalone demo is licensed under the [Apache License 2.0](LICENSE). This release does not license nonpublic PAXCORE4 components or grant general rights to use the project name or branding.
