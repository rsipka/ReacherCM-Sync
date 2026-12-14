# ReacherCM-Sync code review · 14 December 2026

Reviewed [ReacherCM-Sync main](https://github.com/rsipka/ReacherCM-Sync/tree/6d549e381420e232a4d4e29cbef7cb1191ed99e7) with [ReacherCM main](https://github.com/rsipka/ReacherCM/tree/ee9fe4745d733b346ca62ddf4956006b445c6486). The review sampled portal and device authorization, vault API contracts, sync events and terminal history, Reacher Link, backup publication, and web delivery. Workload estimates include regression coverage.

| Priority | Finding | Workload |
| --- | --- | --- |
| P2 | Missing web assets inherit a one-year cache lifetime | Small |
| P2 | Compose reports the web service healthy without an installed build | Small |
| P2 | Backup success can survive a crash that loses the archive directory entry | Small–medium |

## P2 · Apply immutable caching only to successfully opened assets

The static handler sets immutable caching before checking whether a hashed asset exists in the current or retained build. A missing chunk gets HTTP 404 with `Cache-Control: public, max-age=31536000, immutable`. An asset requested while rolling between builds can stay unavailable to clients even after it becomes available again. A local handler test confirmed the status and header. Set immutable caching after successfully opening the file and give missing responses an explicit short lifetime or `no-store`. Add a test covering a 404 and the same asset becoming available afterward. [Static handler](https://github.com/rsipka/ReacherCM-Sync/blob/6d549e381420e232a4d4e29cbef7cb1191ed99e7/cmd/reachersync/web_app.go#L114-L148)

## P2 · Check whether the installed web build can be served

The web health endpoint returns 204 before evaluating the build root. Compose uses that endpoint and marks the service healthy even when the first signed download failed and every page returns 503. The existing test confirms that combination. Keep a separate liveness endpoint if needed and make the Compose readiness probe check for a readable entry point. Test automatic installation, a failed first download, and a mounted build. [Static handler](https://github.com/rsipka/ReacherCM-Sync/blob/6d549e381420e232a4d4e29cbef7cb1191ed99e7/cmd/reachersync/web_app.go#L82-L112) · [Compose probe](https://github.com/rsipka/ReacherCM-Sync/blob/6d549e381420e232a4d4e29cbef7cb1191ed99e7/compose.yaml#L124-L131) · [Existing test](https://github.com/rsipka/ReacherCM-Sync/blob/6d549e381420e232a4d4e29cbef7cb1191ed99e7/cmd/reachersync/web_app_update_test.go#L247-L258)

## P2 · Make a published backup durable before recording success

The worker syncs the temporary file and renames it to the final name. It then records success and can prune prior archives without syncing the parent directory. On filesystems that require a directory sync for rename durability, an abrupt host crash can leave a completed database row whose archive is absent. Startup recovery checks only a staged, interrupted run. Sync the backup directory after rename and before recording success or pruning. Check startup behavior when a previously completed archive is missing. [Archive publication](https://github.com/rsipka/ReacherCM-Sync/blob/6d549e381420e232a4d4e29cbef7cb1191ed99e7/internal/backup/worker.go#L166-L210) · [Recovery and completion](https://github.com/rsipka/ReacherCM-Sync/blob/6d549e381420e232a4d4e29cbef7cb1191ed99e7/internal/backup/worker.go#L112-L163)

Run the PostgreSQL-backed portal suite and the socket-based Link and updater tests alongside the application’s cross-client vault checks when addressing these findings. The local Go run passed unit tests that could run without listeners or PostgreSQL. `go vet ./...` also passed.
