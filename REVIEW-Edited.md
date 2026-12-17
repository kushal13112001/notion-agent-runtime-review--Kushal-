# Code Review — Agent Worker Execution Service

**Reviewer:** Kushal Ippili (ippilikushal@gmail.com)
**Date:** 2026-12-17

This is a read-only review. I read every file in the PR and traced the path from the HTTP edge through `submitTask`, the Postgres layer, the scheduler and `processNextQueuedTask`. Line numbers refer to the PR as submitted.

## Summary

The prototype is easy to read and the layering (HTTP, runtime, DB interface, tool client) is a reasonable skeleton. As written, it should not carry real traffic. These are the issues I would block the merge on:

1. **Tenant identity is taken from the request body and never verified** (1.1), and the permission check never ties a worker to the workspace it acts for (1.2). Any caller can run any action in any tenant.
2. **Idempotency keys are global and default to the empty string** (1.4). Tenants can read each other's tasks, and unrelated requests collapse into one.
3. **Two workers can claim and execute the same task** (2.1), because claiming is a SELECT followed by an unconditional UPDATE.
4. **The execution loop retries forever, and failures are recorded as `COMPLETED`** (2.2, 2.3). It is an unbounded retry storm against the gateway, and the `FAILED` state is unreachable.

Findings are ordered by severity within each section.

---

## 1. Security & Data Integrity Findings

### Finding 1.1 — No authentication; tenant and worker identity come from the request body (Critical)

- **Where:** `src/http/server.ts:36-42` (`POST /v1/tasks`) and `:47-52` (`GET /v1/tasks/:id`). `src/config.ts:14` defines `jwtSecret`, but nothing uses it.
- **Impact:** `workspaceId` and `workerId` are copied straight from the JSON body into `TaskRequest`. There is no credential check anywhere. Anyone who can reach the port can submit tasks as any workspace, using any worker, and the gateway will execute them with that tenant's authority. For example: `POST /v1/tasks {"workspaceId":"<victim>","workerId":"<any worker>","action":"db.write","input":{...}}`. The permission check in `submitTask` only validates whatever the caller claimed, so it protects nothing. The audit log also records the forged identity as if it were genuine.
  - Related input-handling problems:
    - `String(body.workspaceId)` turns a missing field into the literal string `"undefined"`.
    - `body.input` is not validated and may be a non-object.
    - `readJson` has no size limit. A large body exhausts memory.
    - `readJson` rejects with a `SyntaxError` on bad JSON, which is not an `AppError`, so it becomes a 500 instead of a 400.
- **Fix:**
  - Authenticate every request (verified JWT or mTLS) and derive `workspaceId` (and the caller's identity) from the verified token. Never accept it from the body.
  - Reject a body whose `workspaceId` disagrees with the token.
  - Validate the body with a schema (types, lengths, required fields, max `input` size), cap the request size, and return 400 for malformed JSON.
  - Make the secret mandatory and fail at startup if it is missing (see 1.7).

### Finding 1.2 — Worker is never checked against the workspace it acts in (Critical)

- **Where:** `src/permissions.ts:19-29`. `getWorker(workerId)` loads the worker by id only, and `worker.workspaceId` is never compared with the `workspaceId` argument. The workspace lookup at `:29` only checks that the workspace exists.
- **Impact:** Workspace A's worker (or any worker in the system) can be used to submit tasks for workspace B, as long as the action matches one of its scopes. Combined with 1.1, this is a full cross-tenant execution bypass. Both checks also reach the database by id alone, so nothing at the data layer enforces ownership either.
- **Fix:**
  - Require `worker.workspaceId === workspaceId` and deny with `worker_workspace_mismatch` otherwise. Better still, query `WHERE id = $1 AND workspace_id = $2` so a foreign worker looks like "not found".
  - Scope every query in `postgresClient.ts` by `workspace_id`.
  - Add Postgres Row-Level Security as defence in depth.

### Finding 1.3 — Scope check is a substring match (High)

- **Where:** `src/permissions.ts:34`: `worker.allowedScopes.some((scope) => action.includes(scope))`.
- **Impact:** A scope is granted if it appears anywhere in the action string.
  - A worker with scope `"read"` is authorised for `"db.read_secrets"`, `"admin.thread_read_all"` or `"page.read;delete"`.
  - An empty-string scope matches every action.
  - The check relies on attacker-controlled action text and on naming conventions that nothing enforces.
- **Fix:**
  - Define a scope grammar such as `<resource>.<verb>`, with an explicit wildcard form like `page.*`.
  - Match exactly, or by prefix up to a delimiter. Reject empty scopes when workers are created.
  - Validate `action` against a registry of known actions before authorising it. Unknown actions are denied.

### Finding 1.4 — Idempotency lookup is global, and a missing key becomes `""` (Critical)

- **Where:** `src/db/postgresClient.ts:65-71` (`WHERE idempotency_key = $1`, no workspace filter), `src/runtime/workerRuntime.ts:40-43` (returns the existing task) and `src/http/server.ts:41` (`String(body.idempotencyKey ?? "")`).
- **Impact:** Two distinct failure modes:
  - **Cross-tenant leak:** if tenant B submits a key that tenant A has used, B gets A's `TaskRecord` back with a 202. That includes A's `input` and, once finished, A's `result`. Keys are often guessable (counters, timestamps, hashes of the request), so this is an information disclosure.
  - **Collapse of keyless requests:** a request with no key gets `""`. The first keyless task ever created is returned for every later keyless request, from any tenant. Real work is silently dropped and another tenant's data is returned.
  - Authorisation runs before the lookup, but the returned row is never checked against the caller, so that does not help.
- **Fix:**
  - Scope uniqueness to the tenant: `UNIQUE (workspace_id, idempotency_key)`. Look up with both columns.
  - Require a non-empty key (or generate one server-side and say so in the API contract).
  - Store a hash of the request and return 409 (or 422) when a key is reused with a different payload.
  - See 2.6 for the race in the check-then-insert itself.

### Finding 1.5 — `GET /v1/tasks/:id` has no ownership check (High)

- **Where:** `src/http/server.ts:47-52`, `src/db/postgresClient.ts:94-100`.
- **Impact:** Any caller who knows or obtains a task id can read its `input`, `result`, `error` and status. Task ids are random UUIDs, which helps, but ids appear in logs, error messages and client systems, and unguessable ids are not an authorisation mechanism. Task inputs and results are customer data by definition.
- **Fix:** Authenticate the caller, take the workspace from the token, and query `WHERE id = $1 AND workspace_id = $2`. Return 404 for tasks in other workspaces so existence is not disclosed.

### Finding 1.6 — Authorisation is not re-checked before execution (High)

- **Where:** `src/runtime/workerRuntime.ts:79-130`. The doc comment on `authorizeWorkerAction` (`src/permissions.ts:8-12`) says it is "called... again before it executes", but `processNextQueuedTask` never calls it.
- **Impact:** The check happens once at submit time. If a worker is disabled, loses a scope, or its workspace is suspended or deleted after the task was queued (the queue can hold work for a long time), the task still executes with the old permission. That is a time-of-check/time-of-use gap on exactly the control the service exists to enforce. It also means a poisoned task persists even after an incident response disables the worker.
- **Fix:** Re-run authorisation on the claimed task immediately before calling the gateway, using the `workspace_id` and `worker_id` stored on the task. If it fails, mark the task `FAILED` with a clear reason and audit the denial. Keep it cheap with a short-TTL cache whose invalidation is bounded to seconds.

### Finding 1.7 — Insecure defaults and secrets in config (Medium)

- **Where:** `src/config.ts:12-14`.
- **Impact:** `JWT_SECRET` falls back to `"dev-secret"` and `DATABASE_URL` falls back to a URL with a password. A misconfigured production deploy silently runs with a publicly known signing secret and a default DB credential. `parseInt` of a bad env value produces `NaN` with no error, and `NaN` as `pollIntervalMs` or `workerConcurrency` fails in odd ways (for example, zero worker loops).
- **Fix:** Fail fast at startup if a required secret is missing or malformed, with defaults only in an explicit dev/test mode. Validate numeric config (range, integer). Load secrets from a secret manager rather than plain env.

### Finding 1.8 — The tool gateway gets no tenant context or credential (Medium)

- **Where:** `src/tools/toolClient.ts:25-30` sends only `{ action, input }`, with no `Authorization` header, workspace id or task id. `src/index.ts:17` defaults to `http://tool-gateway:9000` over plain HTTP.
- **Impact:** The gateway cannot tell whose task it is running, so it cannot enforce tenancy or per-workspace credentials. The service acts as a confused deputy: the gateway has to trust the worker service completely. Any tenant-confusion bug here (1.1, 1.2) propagates directly into customer data. Without a task id, the gateway also cannot de-duplicate retried calls (2.2).
- **Fix:** Send the workspace id, worker id and task id with each call, signed or carried in a short-lived, workspace-scoped token. Use TLS/mTLS to the gateway. Pass an `Idempotency-Key` header (the task id plus attempt rules, see 2.2).

### Finding 1.9 — Audit trail is incomplete and untrustworthy (Medium)

- **Where:** `src/runtime/workerRuntime.ts:28-36, 60-67, 120-127`.
- **Impact:**
  - Denied attempts write attacker-supplied `workspaceId`, `workerId` and `action` into the audit table. This is a log-injection and unbounded-growth vector, with no rate limit.
  - The insert and the audit entry are separate statements (2.7), so the audit can be missing for a task that exists.
  - `"executed"` is written unconditionally, even when the call failed or never produced a result. `"failed"` is never emitted.
  - `console.error` at `:112` bypasses the structured logger and may print tool errors containing customer data.
- **Fix:** Write audit rows in the same transaction as the state change. Emit `"failed"` accurately. Rate-limit and size-limit denial logging. Use the structured logger with a redaction policy.

---

## 2. Concurrency & Reliability Findings

### Finding 2.1 — Two workers can claim and run the same task (Critical)

- **Where:** `src/db/postgresClient.ts:102-107` (`getNextQueuedTask`: a plain `SELECT … LIMIT 1`, no lock) and `src/runtime/workerRuntime.ts:83-91`. The following `updateTaskStatus` (`postgresClient.ts:109-133`) sets `RUNNING` with `WHERE id = $1` only, not `AND status = 'QUEUED'`.
- **Impact:** Claiming is a read followed by an unconditional write. Every idle loop on every instance runs the identical query against the same oldest row, so concurrent claims are routine, not rare. Sequence:
  1. Worker X (instance 1) and worker Y (instance 2) both `SELECT … ORDER BY created_at LIMIT 1` and get task T.
  2. Both run `UPDATE tasks SET status='RUNNING', attempts=1 WHERE id=T`. Both succeed. Neither notices.
  3. Both call the gateway with the same action. The side effect (database write, third-party API call, email) happens twice.
  4. Both write `COMPLETED`, so the last writer wins on the result. Two `executed` audit rows are written.
  - With many instances × 16 loops, every poll tick also makes all idle loops fight for the same head-of-queue row (a thundering herd).
- **Fix:** Claim atomically in one statement, with a lease:
  ```sql
  UPDATE tasks SET status = 'RUNNING', attempts = attempts + 1,
         locked_by = $1, lease_expires_at = now() + interval '60 seconds',
         updated_at = now()
  WHERE id = (
    SELECT id FROM tasks
    WHERE status = 'QUEUED' AND run_after <= now()
    ORDER BY created_at
    FOR UPDATE SKIP LOCKED
    LIMIT 1)
  RETURNING ...;
  ```
  Make every later transition conditional (`WHERE id = $1 AND status = 'RUNNING' AND locked_by = $2`) and check the row count, so a worker that lost its lease cannot overwrite the outcome. Add a partial index on `(created_at) WHERE status = 'QUEUED'`.

### Finding 2.2 — Infinite, un-backed-off retry loop with no error classification (Critical)

- **Where:** `src/runtime/workerRuntime.ts:96-110`. The unused helper is `src/runtime/retry.ts`.
- **Impact:** Inside `while (true)`, any response with `statusCode >= 400` and any timeout hits `continue`.
  - **Retry storm:** there is no attempt cap, no delay and no jitter. A gateway that returns 429 or 503 is hit in a tight loop by every worker, which makes the overload worse. `withBackoff` exists and is never used.
  - **Permanent failures retried forever:** 400, 401, 403 and 404 are caller errors that will never succeed. The task never leaves the loop.
  - **Worker slot exhaustion:** each stuck task holds one of the 16 loops for good. A few poison tasks stop an instance from doing any work.
  - **Duplicate side effects:** a timeout does not mean the call did not run. Retrying a non-idempotent action after a timeout can apply it twice, and the gateway has no idempotency key to prevent it (1.8).
  - The `attempts` column is written once (as 1) and never consulted.
  - `tool.call` can also return a 2xx whose body is not JSON. `res.json().catch(() => null)` hides that and records `result = null`.
- **Fix:**
  - Classify outcomes: success, retryable (timeout, connection reset, 429, 5xx), terminal (other 4xx).
  - Retry retryable errors with `withBackoff` (or, better, by re-queueing the task with a `run_after` time so the worker slot is released), honour `Retry-After`, and cap attempts. Past the cap, mark `FAILED` (or move to a dead-letter state).
  - Put an overall deadline on the task in addition to the per-call timeout.
  - Pass a stable idempotency key (task id) to the gateway so retries are safe.

### Finding 2.3 — Failures are recorded as success; `FAILED` is unreachable (Critical)

- **Where:** `src/runtime/workerRuntime.ts:111-118` and `src/types.ts:1` (`"FAILED"` defined but never assigned); `src/db/postgresClient.ts:119` (`COALESCE`).
- **Impact:** If `tool.call` throws something that `isTimeout` does not recognise, the outer `catch` only calls `console.error`. Execution then falls through to `updateTaskStatus(task.id, "COMPLETED", { result: undefined })`. The task is reported `COMPLETED` with no `result` and no `error`, and an `executed` audit row is written.
  - `isTimeout` matches on `err.message`. Node's `fetch` wraps connection failures as `TypeError: fetch failed`, with the real code (`ECONNRESET`, `ECONNREFUSED`) in `err.cause`. Those do not match, so they land here.
  - Callers polling `GET /v1/tasks/:id` see success for work that never ran. The `error` column is never populated.
  - Any exception thrown by the final `updateTaskStatus` or audit call escapes to the scheduler's catch and leaves the task `RUNNING` permanently.
- **Fix:** Make the terminal states explicit. Set `COMPLETED` only when `result` is a real success. In every other terminal path set `FAILED` with `error`, and audit `"failed"`. Inspect `err.cause` as well as the message, or better, classify with error types or codes rather than regexes on messages.

### Finding 2.4 — No lease, heartbeat or crash recovery (High)

- **Where:** `src/runtime/workerRuntime.ts:88-91`, `src/db/postgresClient.ts` (no `locked_by` or lease columns), `src/runtime/scheduler.ts`.
- **Impact:** If a process is OOM-killed, deployed over, or loses its DB connection after setting `RUNNING`, the task stays `RUNNING` forever. Nothing times it out or re-queues it. Rolling deploys of many instances will leak stuck tasks every time. A task that has really been running for too long is also indistinguishable from a dead one.
- **Fix:** Add `lease_expires_at` (and `locked_by`) set at claim time. Workers extend it with a heartbeat while executing. A reaper (or the claim query itself) re-queues tasks whose lease has expired, subject to the max-attempt cap. A worker that finds it lost its lease must stop and not write a result.

### Finding 2.5 — Unguarded state transitions and non-atomic updates (High)

- **Where:** `src/db/postgresClient.ts:109-133`; `src/runtime/workerRuntime.ts:88-91`.
- **Impact:**
  - `updateTaskStatus` can move a task from any state to any other (for example, overwrite a `FAILED` or `COMPLETED` row because a stale worker finished late).
  - `attempts` is `task.attempts + 1` computed from a snapshot, not an atomic increment, so concurrent claimers lose counts.
  - `COALESCE` means a field can never be cleared, for example `error` on a retry that later succeeds.
  - `updated_at` comes from the application clock. Instances with clock skew produce inconsistent ordering.
  - `rowToTask(res.rows[0])` throws on an unknown id (`undefined`), which is an unhandled error path.
  - `JSON.stringify(patch.result)` stores `null` and "no result" differently from each other.
- **Fix:** Encode the state machine in SQL: `UPDATE … WHERE id = $1 AND status = $expected` (and the lease owner), check the row count, and return a distinct "lost the race" result. Use `attempts = attempts + 1` and `updated_at = now()` in SQL. Use explicit nullable parameters instead of `COALESCE`.

### Finding 2.6 — Check-then-insert idempotency is racy (High)

- **Where:** `src/runtime/workerRuntime.ts:40-58`.
- **Impact:** The code reads `findTaskByIdempotencyKey` and then inserts. Two concurrent requests with the same key (the client retried after a timeout, or a load balancer retried) both see "not found" and both insert, unless a unique index exists. If one does, the loser gets a raw unique-violation, which surfaces as a 500 rather than the existing task. If it does not, the duplicate request produces a duplicate task, which defeats the point of the key. The audit row is also duplicated.
- **Fix:** Create `UNIQUE (workspace_id, idempotency_key)`. Use `INSERT … ON CONFLICT (workspace_id, idempotency_key) DO NOTHING RETURNING …`, and on conflict select and return the existing row. Compare a request hash and return 409 on mismatch (see 1.4).

### Finding 2.7 — Multi-statement writes without transactions (Medium)

- **Where:** `src/runtime/workerRuntime.ts:58-67, 115-127`; `src/db/sql.ts` (the interface exposes only `query`).
- **Impact:** Task insert plus its audit row, and the final status update plus its audit row, are separate round trips on possibly different pooled connections. A crash between them leaves a task with no audit trail, or an audit entry for a task that was not saved. A transactional claim (`FOR UPDATE SKIP LOCKED` inside a transaction, or a single-statement `UPDATE … RETURNING`) cannot be expressed through this interface if it needs a held connection.
- **Fix:** Extend `SqlClient` with a `transaction(fn)` method that checks out one connection. Write the state change and its audit (or outbox) row in the same transaction.

### Finding 2.8 — Scheduler can hot-spin, hammer the database and cannot shut down (Medium)

- **Where:** `src/runtime/scheduler.ts:16-26, 37-39`; `src/index.ts:21`.
- **Impact:**
  - In `runWorkerLoop`, the `catch` logs and loops again with no sleep. If the database is down, every loop spins as fast as the connection fails, producing a log flood and a connection storm during exactly the outage when the database needs relief.
  - Idle loops poll every 250 ms. At 16 loops per instance and, say, 50 instances, that is about 3,200 polls per second against one table, even with no work.
  - Loops are fire-and-forget (`void`) with no stop signal. On SIGTERM, in-flight tasks are cut off, and (given 2.4) are left `RUNNING`. Unhandled rejections or a stuck `await` are invisible, since there is no health or liveness signal.
- **Fix:** Back off with jitter on errors as well as on empty polls. Use `LISTEN/NOTIFY` or a queue's long-poll instead of tight polling. Add a graceful shutdown (`AbortSignal`, drain in-flight work, release leases). Expose liveness and readiness.

### Finding 2.9 — Global FIFO with no fairness or backpressure (Medium)

- **Where:** `src/db/postgresClient.ts:104` (`ORDER BY created_at ASC LIMIT 1`, all tenants).
- **Impact:** One tenant that submits a large burst fills the head of the queue, and every other tenant waits behind it (noisy neighbour). The submit path has no quota, rate limit or queue-depth limit, so nothing pushes back, and the table grows without bound. The sort needs an index on `(status, created_at)` or it degrades into a sequential scan as the table grows.
- **Fix:** Per-workspace concurrency caps and rate limits, with fair scheduling across workspaces (for example round-robin or weighted by plan). Return 429 when a workspace's queue exceeds its limit. Add a partial index for queued work, and archive or partition finished tasks.

### Finding 2.10 — `createPgClient` is declared but never defined (Medium, correctness)

- **Where:** `src/index.ts:9`: `declare function createPgClient(databaseUrl: string): SqlClient;`.
- **Impact:** `declare` emits no implementation, so `main()` throws `ReferenceError: createPgClient is not defined` at runtime. The service as submitted cannot start. It also means the connection pool settings (size, timeouts, TLS, statement timeout) have not been chosen, and these matter a lot for the points above.
- **Fix:** Implement it with `pg.Pool`, with an explicit pool size matched to `workerConcurrency`, `statement_timeout`, `idle_in_transaction_session_timeout` and TLS.

---

## 3. Scaling & Architecture Recommendations

Before this carries real traffic, I would insist on the following, roughly in priority order.

- **Identity first.** Authenticate at the edge, derive the workspace from a verified token, and treat every body field as untrusted. Carry `workspace_id` on every row, every query and every downstream call. Add Postgres RLS (or equivalent) so a missed `WHERE` clause cannot leak across tenants. Enforce worker-to-workspace binding in the data model with a composite foreign key.
- **Claiming work safely.** Use one-statement atomic claims with `FOR UPDATE SKIP LOCKED`, leases with heartbeats, and a reaper. All transitions are conditional on the current state and lease owner. This makes "at-least-once with lease-based exclusion" the explicit contract.
- **Right queue for the scale.** Postgres with `SKIP LOCKED` and a partial index is a reasonable queue up to a few thousand tasks per second, and it keeps the task row and its state in one transaction, which is valuable early. At 10M+ users with bursty agent workloads, I would move dispatch to a real queue or workflow engine (SQS/Kafka, or Temporal for long multi-step agents), keeping Postgres as the source of truth for task state, fed through a transactional outbox. Avoid polling with N × 16 loops, and use push or long-poll delivery.
- **Idempotency end to end.** Unique `(workspace_id, idempotency_key)` with `ON CONFLICT` and request-hash comparison at submit. A stable per-task idempotency key passed to the gateway so retries cannot duplicate side effects. Document which actions are safe to retry after an ambiguous timeout, and treat the rest as "at most once, surface unknown outcome" rather than silently re-running them.
- **Retry policy and failure handling.** An error taxonomy (retryable, terminal, unknown). Retries are re-queued with `run_after` and exponential backoff with jitter, not held inside a worker slot. Max attempts, a dead-letter state with an operator re-drive path, an overall task deadline, and a circuit breaker per gateway or per tool so a bad dependency does not consume every worker.
- **Isolation and fairness.** Per-workspace quotas and concurrency caps by plan, weighted fair scheduling, separate queues or priority lanes for large tenants, and bulkheads so one workspace's slow tool cannot starve others. Consider cell-based deployment (shard workspaces across independent stacks) to bound the blast radius and the size of any single database.
- **Backpressure.** Bounded queue depth per workspace and globally, 429 with `Retry-After` on submit, load shedding at the API tier, and autoscaling workers on queue age and depth (not CPU).
- **Separate the processes.** Run the API and the workers as independent deployments so they scale and fail independently. A burst of submissions should not compete with execution for the same event loop and DB pool.
- **Data lifecycle.** Partition `tasks` and `audit_logs` by time (and possibly by tenant hash), set retention, archive finished tasks out of the hot table, and keep the audit log append-only with restricted write access. Use read replicas for `GET` status reads, and consider caching status for completed tasks.
- **Observability.** Structured logs with `workspace_id`, `task_id`, `worker_id` and attempt on every line, and no raw customer data. Metrics: queue depth and oldest-task age per workspace, claim latency, time in each state, attempts distribution, gateway latency and error rate by action, lease expirations, and dead-letter count. Distributed tracing from the HTTP request through the task to the gateway call. Alerts on stuck `RUNNING` tasks, growing queue age and rising failure rate, plus an SLO for submit-to-start latency.
- **Operational hygiene.** Fail-fast config validation, secrets from a secret manager, graceful shutdown with lease release, health and readiness endpoints, connection pool and statement timeouts, request size limits, and a load test of the claim path before launch.

---

## Notes / Questions

- `src/index.ts:9` declares `createPgClient` but never implements it, so I assumed the real driver wiring is out of scope for this PR. Please confirm, along with the intended pool configuration.
- Is there an authenticating gateway or mesh in front of this service that injects identity? If so, the contract needs to be written down and enforced here. `jwtSecret` suggests JWTs were intended but the verification step is missing.
- What is the intended action and scope naming scheme? The substring check in 1.3 suggests none has been defined. I would ask for a registry of actions and a scope grammar.
- Is the gateway multi-tenant aware, and does it support idempotency keys? That determines how safely we can retry after a timeout (2.2).
- Which tool actions are safe to retry, and which have irreversible side effects? That should drive per-action retry policy.
- I assumed the schema has a unique index on `tasks.id` only. Please share the DDL, in particular whether any constraint exists on `idempotency_key`, any index on `status`/`created_at`, and any foreign keys on `audit_logs`.
- I did not assess dependencies, the build setup or tests. There are none in the PR, and I would ask for tests around claiming (a concurrency test with two claimers), idempotency (duplicate and cross-tenant keys) and the retry and failure paths before merging.
