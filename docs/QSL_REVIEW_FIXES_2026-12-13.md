# QSL — code review fixes (2026-12-13)

Findings from a full read of the workspace on 2026-12-13 at commit
`ce3c290`. Each item is independently mergeable and written so an
agent can pick it up cold: problem, evidence (file:line at that
commit), proposed fix, acceptance criteria. Line numbers drift; the
symbol names do not.

Rules that apply to every item (from `AGENTS.md`):

- No `unsafe`. rustls + ring only; never native-tls. Turso stays
  `default-features = false`. No `imap_*` / `jmap_*` IPC names.
- Network is forbidden in tests. Mock the backend or use fixtures.
- New `.rs` files need `// SPDX-License-Identifier: Apache-2.0`.
- Commit with `git commit -s`. Run the PR gate before pushing:
  `cargo fmt --all --check`, `cargo clippy --workspace --all-targets
  -- -D warnings`, `cargo test --workspace`, `cargo deny check`,
  `reuse lint`.

## Status legend

- **Open** — not started.
- **Partial** — some pieces shipped, gap remains.
- **Done** — verified shipped.

## Verification snapshot at review time

- `cargo fmt --all --check`: pass.
- Workspace `clippy` / `test` on Windows: **does not build.** The
  `aegis` crate (unconditional dep of `turso_core` 0.5.3) needs
  `clang-cl.exe`. See item 0.
- `clippy -D warnings` and `cargo test` on the nine crates that do
  not depend on `qsl-storage` (core, mime, auth, imap-client,
  smtp-client, jmap-client, search, ipc, telemetry): clean, 191
  tests pass. Storage, sync, desktop and mailcli tests were not
  run on Windows.

---

## P0 — build, policy, correctness blockers

### 0. Windows build requires LLVM / clang-cl (toolchain gap) — Open

**Problem.** `cargo build` fails on a stock VS2022 install because
`aegis` 0.9.8 (via `turso_core` 0.5.3) compiles C with `cc` and
looks for `clang-cl.exe`. CI only runs `ubuntu-latest`
(`.github/workflows/ci.yml:35`), so nobody sees this.

**Fix (preferred).** `turso_core` already enables `aegis`'s
`pure-rust` feature on macOS and Android (`turso_core` 0.5.3
`Cargo.toml`, target-specific `aegis` deps). Do the same for
Windows from our side, relying on Cargo feature unification. In
`crates/storage/Cargo.toml`:

```toml
[target.'cfg(windows)'.dependencies]
# Force aegis's pure-Rust backend so Windows builds need no C
# compiler (turso_core only does this for macOS/Android).
aegis = { version = "0.9", features = ["pure-rust"] }
```

Mark it as used if `unused_crate_dependencies` or `cargo-machete`
complains. Confirm `cargo deny check` still passes (aegis is MIT
and already in the tree).

**Fallback.** If `pure-rust` does not unify as expected, document
LLVM in `AGENTS.md` under "Platform build dependencies"
(`winget install LLVM.LLVM`, `clang-cl.exe` on `PATH`).

**Also.** Re-add `windows-latest` to the CI matrix, as the comment
at `ci.yml:26-34` already asks for, so this cannot regress
silently.

**Acceptance.** `cargo build --workspace` succeeds on a stock
VS2022 Windows install with no LLVM present.

### 1. native-tls and OpenSSL are in the dependency tree — Open

**Problem.** `Cargo.toml:84` is
`turso = { version = "0.5", default-features = false, features = ["sync"] }`.
Turso's `sync` feature pulls `hyper-tls` → `native-tls` →
`openssl-sys` (on Linux). This violates the TLS policy in
`AGENTS.md` and `DESIGN.md`. The feature is unused: `qsl-storage`
only calls `turso::Builder::new_local` (`crates/storage/src/turso_conn.rs:73`).
The comment at `Cargo.toml:82-83` ("we keep `sync` because
`qsl-storage` drives the sync SDK") is stale.

**Fix.**
- Change to `features = []` (or drop `features` entirely) and
  rewrite the comment.
- In `deny.toml` `[bans]`, add `deny = [{ name = "native-tls" },
  { name = "openssl-sys" }, { name = "openssl" }]` so regression
  fails `cargo deny check`.
- Also drop `turso_sync_engine` / `turso_sync_sdk_kit` from
  `NOISY_THIRD_PARTY_SUPPRESSIONS` in `crates/telemetry/src/lib.rs`
  if they disappear from the tree (harmless if left).

**Acceptance.** `cargo tree -i native-tls` prints nothing on all
targets (`--target x86_64-unknown-linux-gnu` too). `cargo deny
check` passes and would fail if `native-tls` were re-added.

### 2. JMAP delta sync is broken in two ways — Open

**2a. Wrong cursor type persisted on first sync.** The initial sync
(no `since`) runs `Email/query` and persists
`query.query_state()` as the folder's `backend_state`
(`crates/jmap-client/src/lib.rs:281`). Every later sync passes that
value to `Email/changes` (`lib.rs:240`), which expects the `Email`
type *state*, not a query state (RFC 8620 §5.2 vs §5.6). Servers
are expected to reject it with `cannotCalculateChanges`; there is no
fallback, so each delta sync errors with `MailError::Protocol` and
the folder never updates after bootstrap. This likely masks 2b in
practice.

**Fix 2a.** Persist the `Email` state instead. `Email/get` responses
carry it: take `state` from the first `Email/get` of the sync (or
issue `Email/get` with `ids: []` to read it cheaply). Additionally,
on `cannotCalculateChanges` from `Email/changes`, fall back to the
full `Email/query` path and reset the cursor.

**2b. Changed emails stamped with the requested folder.**

**Problem.** `JmapBackend::list_messages` with `since` calls
account-wide `Email/changes` (`crates/jmap-client/src/lib.rs:240`)
and then builds headers with `folder_id: folder.clone()` at
`lib.rs:313` regardless of the email's `mailboxIds`. When
`sync_folder` runs for Inbox it re-points every changed message to
Inbox; when it runs for Sent it re-points the same ids to Sent; the
reconcile pass in `crates/sync/src/lib.rs:168-200` then prunes and
re-adds. Messages bounce between folders every sync tick.

**Fix.** After `Email/get` on the changed ids, keep only emails
whose `mailbox_ids()` contains the backend mailbox id for `folder`
(the same key `email_to_headers` at `lib.rs:657` uses). Emails that
left the folder should be reported as deleted for that folder.
Longer term, use `Email/queryChanges` per mailbox with
`inMailbox` filter, which returns per-folder added/removed.

**Acceptance.** (2a) Test: initial sync persists the `Email/get`
state, not the query state; a mocked `cannotCalculateChanges` falls
back to a full query. (2b) Unit test with a mocked `Email/changes` +
`Email/get` response containing emails in two mailboxes:
`list_messages(Inbox, since)` returns only Inbox emails, each with
`folder_id == Inbox`.

### 3. JMAP message bodies never render — Open

**Problem.** `JmapBackend` does not override `fetch_raw_message`;
the trait default at `crates/core/src/mail_backend.rs:205` returns
`MailError::Other("not implemented")`. `fetch_message`
(`jmap-client/src/lib.rs:348`) returns `preview()` only
(`lib.rs:373`). The reader pane's lazy body fetch path therefore
fails for every JMAP account.

**Fix.** Implement `fetch_raw_message`: `Email/get` with
`properties: ["blobId"]`, then `client.download(blob_id)`
(`jmap_client::blob::download`, available in jmap-client 0.4.1).
Optionally fill `fetch_message` from `bodyValues` with
`fetchAllBodyValues`.

**Acceptance.** Fixture-based test: given a recorded `Email/get`
with a `blobId` and a mocked download, `fetch_raw_message` returns
the bytes. Manual: a Fastmail account shows full bodies.

---

## P1 — correctness bugs with user-visible impact

### 4. "Load older" stalls once a folder has more than 500 local rows — Open

**Problem.** `messages_load_older`
(`apps/desktop/src-tauri/src/commands/messages.rs:1445`) computes
the IMAP anchor via
`lowest_imap_uid(&list_by_folder(&*db, &folder, MAX_PAGE_LIMIT, 0))`.
`list_by_folder` returns the newest 500 rows, so the anchor is the
lowest UID among the *newest* 500, not the folder minimum. Every
subsequent call fetches the same window.

**Fix.** Add `messages_repo::min_imap_uid(conn, folder) ->
Option<u64>` that scans `list_ids_by_folder`
(`crates/storage/src/repos/messages.rs:556`) or runs a SQL `MIN`
over parsed ids (ids are `imap|<uv>|<uid>|<folder>`; parsing in
Rust over `list_ids_by_folder` is simplest and avoids string math
in SQL). Use it instead of the 500-row window.

**Acceptance.** Test: folder with 600 rows, UIDs 1..600; anchor is
1, not 101.

### 5. History-sync cancel + immediate restart race — Open

**Problem.** `history_sync_cancel`
(`commands/history_sync.rs:186`) removes the canceller
(`:203`) and deletes the state row (`:231`) while the driver task
may still be mid-chunk. The driver later calls `set_status`
(`:321`, `:355`) and removes the canceller on the same
`(account, folder)` key (`:537`). If the user restarts the pull
before the old driver exits, the old driver overwrites the new job's
status and removes the new job's canceller. Separately,
`history_repo::start` (`repos/history_sync.rs:149`) is an UPSERT
(`:89`), so an old driver's late `start` call can resurrect a row
that cancel just deleted.

**Fix.** Give each run a generation (`u64` or `Uuid`) stored in the
canceller map alongside the token. The driver captures its
generation at spawn and, before every `set_status` /
`update_progress` / canceller removal, checks the map still holds
its generation; otherwise it exits silently. Alternatively store
`run_id` in `history_sync_state` and make `set_status` /
`update_progress` `WHERE run_id = ?`.

**Acceptance.** Test with a mocked slow backend: start, cancel,
start again, let the first driver finish; the second job's row is
still `Running` and its canceller is still registered.

### 6. Outbox durability gaps — Open

Three related issues in `crates/sync/src/outbox_drain.rs` and
`commands/messages.rs`.

**6a. Stale-auth backend retried to DLQ.** `drain` (`:138`) gets a
backend from `BackendResolver` per entry. If that backend's token
expired (cache TTL is 30 min in `backend_factory::get_or_open`,
`backend_factory.rs:80`), `submit_message` returns
`MailError::Auth` and the entry is backed off and retried against
the *same* cached backend until `MAX_ATTEMPTS`. Fix: on
`MailError::Auth`, the resolver implementation in the desktop app
should call `backend_factory::evict` (`:151`) and retry once in the
same pass, mirroring `with_auth_retry` (`:158`). The resolver is
`AppHandleResolver` at `sync_engine.rs:1034`; today it calls
`get_or_open` and never evicts.

**6b. Send succeeded, delete failed → duplicate send.** In
`process_one` (`outbox_drain.rs:~171-197`), a successful dispatch is
followed by `outbox_repo::delete`; on delete failure the code
deliberately returns `DrainOutcome::Retrying` with the comment
"next drain will retry the send (which is idempotent for STORE and
Email/set keyword updates)". That reasoning is true for flag ops but
false for `submit_message` (and `save_draft` APPEND): the mail is
sent twice. Fix only the non-idempotent op kinds; flag ops can keep
retrying. Fix: after a
successful submit, retry the delete a few times locally; if it still
fails, log at `error` and mark the row DLQ with reason
`sent_but_not_cleared` so it is never retried. (Marking the row
sent *before* submitting would lose mail on a crash instead; do not
do that.)

**6c. Draft lost on DLQ.** `messages_send`
(`commands/messages.rs:1365`) deletes the draft when the outbox row
is enqueued, so a dead-lettered send leaves the user with only a
banner (emitted as a synthetic `FolderError` with an empty account
id). Fix: keep the draft until the drain confirms success (delete
the draft in the drain's success path using a `draft_id` carried in
the payload), or re-create a draft from the payload on DLQ.

**6d. Doc mismatch.** `crates/storage/src/repos/outbox.rs:44`
`MAX_ATTEMPTS = 5`, but the docs around `outbox_drain.rs:207` say
"6th failure". `attempts + 1 >= MAX_ATTEMPTS` DLQs on the 5th
failure. Pick one and fix the comments.

**Acceptance.** Tests in `crates/sync` with a mock backend: (a) Auth
on first call then Ok → sent in one pass, resolver `evict` called
once; (b) submit Ok + delete Err → exactly one submit, row DLQ'd;
(c) DLQ → draft still exists.

### 7. `sync_db` lock held across network I/O — Open

**Problem.** `drain_outbox_once` (`sync_engine.rs:534`) holds
`state.sync_db.lock()` for the whole drain including SMTP sends.
`sync_one_folder` (`:640`) and `bootstrap_account` (`:581`) hold it
across `sync_folder`, which does per-message body fetches. The IPC
connection (`state.db`) is separate so the UI still reads, but
every other sync task (IDLE wakeups, pollers, history pulls that
share `sync_db`) queues behind slow network.

**Fix.** Split `qsl_sync::sync_folder` into fetch (network, no DB)
and apply (DB, no network) phases, or acquire the lock per DB
statement batch inside `sync_folder` instead of around it. For the
drain, read the pending rows under the lock, release, send, then
re-acquire to delete/mark.

**Acceptance.** No `.await` on a `MailBackend` method while a
`sync_db` `MutexGuard` is alive (grep-able).

### 8. Watcher pool rebuild leaks IDLE connections; double bootstrap — Open

**Problem.** `run_once` spawns watchers and discards the handles
(`sync_engine.rs:274`, `:287`, `:299`). On `accounts_changed`
(`:159-186`) a new pool is built while the old watchers stay
connected until their next `tx.send` fails. Gmail caps IMAP at 15
connections per account; with 10 watchers per pool, one rebuild
exceeds it. `accounts_add_oauth` both spawns `sync_one_account`
(`commands/accounts.rs:233`) and notifies `accounts_changed`
(`:248`), so a new account bootstraps twice.

**Fix.** Keep the `JoinHandle`s in a `Vec` (or `JoinSet`) owned by
`run_once`; on rebuild, `abort()` them (or send a shutdown signal
through a `CancellationToken` passed to `spawn_watcher`) before
spawning the new pool. In `accounts_add_oauth`, drop the direct
`sync_one_account` spawn and rely on the `accounts_changed`
rebuild (which bootstraps), or vice versa.

**Acceptance.** Unit test on the pool builder: after two rebuilds
the number of live watcher tasks equals one pool's worth. Adding an
account logs one bootstrap.

### 9. Account row persisted before the keychain write — Open

**Problem.** `accounts_add_oauth` inserts the account row
(`commands/accounts.rs:199`) and then writes the refresh token to
the keychain (`:206`). If the keychain call fails (locked Secret
Service, Credential Manager denial), the account exists with no
credential and every backend open fails with `Auth`. `:157` also
logs the email address at `info`.

**Fix.** `vault.put` first; insert the row only on success; on
insert failure, `vault.delete` to clean up. Downgrade the email log
to `debug` or log a hash/prefix.

**Acceptance.** Mocked vault that errors → no row in `accounts`.

### 10. Move/archive leave stale IMAP ids and orphan blobs — Open

**Problem.** `messages_move` (`commands/messages.rs:1105`) and
`messages_archive` (`:1165`) update the local `folder_id` while the
message id still encodes the source `<uidvalidity>|<uid>|<folder>`.
The blob was stored under the source folder's path; `messages_delete`
(`:1264`) derives the blob path from the current `folder_id`, so it
misses and the blob leaks. The next sync of the destination folder
inserts the message under its new UID, leaving the moved row as a
duplicate until the source folder's reconcile prunes it.

User-visible symptom: opening a moved message before the next sync
fails. The reader looks for the blob under the new `folder_id`,
misses, then calls `fetch_raw_message` with the stale id, which
names the source folder and a UID the server no longer has there.

**Fix.** On move/archive, delete the local row (and blob) instead of
re-pointing `folder_id`; let the destination folder's next sync (or
an immediate `sync_one_folder` on the destination) re-add it. If
optimistic UI needs the row to appear in the destination now, insert
a placeholder keyed by `Message-ID` that the sync upserts over. At
minimum, make blob path derivation independent of `folder_id`
(key blobs by message id only).

**Acceptance.** Move then delete leaves no file in the blob store;
source and destination folders have one row for the message after
one sync.

### 11. `threads.message_count` never decremented — Open

**Problem.** `crates/storage/src/repos/threads.rs:84` increments
`message_count`; nothing decrements it on `messages_repo::delete`
(`repos/messages.rs:645`) or on the reconcile prune in
`sync/src/lib.rs:190-198`. Thread badges drift upward.

**Fix.** Decrement in `messages_repo::delete` (same tx) or compute
the count with a `COUNT(*)` join in `threads::list` and drop the
column.

**Acceptance.** Insert 3 messages in a thread, delete 1, count is 2.

---

## P2 — security hardening (defence in depth; no known exploit)

### 12. Host webview CSP is `null` — Open

`apps/desktop/src-tauri/tauri.conf.json:24`. The reader iframe has
its own meta CSP, but the host page has none. Set a CSP that allows
`'self'`, `tauri:` / `ipc:` schemes, inline styles Dioxus needs, and
`frame-src 'self' data:`-style sources for the srcdoc iframe. The UI
is a Dioxus WebAssembly bundle, so `script-src` must include
`'wasm-unsafe-eval'` or the app will not boot. Verify Dioxus hot
reload still works in dev, and test the pop-out reader window too.

### 13. postMessage listener does not check `e.source` — Open

`apps/desktop/ui/src/app.rs:155` checks `e.origin === 'null'` and
`data.type`. Add `if (e.source !== readerIframe.contentWindow)
return;` (look the iframe up by id at dispatch time; the srcdoc
iframe is at `app.rs` ~6038). The pop-out reader
(`apps/desktop/ui/src/reader_only.rs:141`) renders its own srcdoc
iframe; apply the same check wherever that window listens.

### 14. `open_external_url` falls through on parse failure and logs full URLs — Open

`commands/reader.rs:56-66`. On `Url::parse` failure the raw string
is still handed to `webbrowser::open`. Return an error instead.
Reduce the `warn!(url = %target)` to host-only or `debug`.
Likewise `mailto.rs:73` logs recipients and subject at `info`;
drop to `debug`.

### 15. Remote-content trust keyed on spoofable `From` — Open

`remote_content_opt_ins` is keyed on the unauthenticated `From`
address. Until DKIM/ARC results are available, show the opt-in UI
as "trust this sender address" and never auto-load when the
`From` display name and address domain disagree. Track as a known
issue in `docs/KNOWN_ISSUES.md` if not fixed.

### 16. OAuth flow sends Google-specific params to every provider — Open

`crates/auth/src/flow.rs:166-167` appends `access_type=offline` and
`prompt=consent` unconditionally. Microsoft ignores `access_type`
but `prompt=consent` forces re-consent on every login. Move both
behind a per-provider flag in `provider.rs`.

### 17. Link cleaner over-strips generic params — Open

`crates/core/src/link_cleaner.rs:89-91` strips `ref`,
`publication_id`, `post_id` on every host. These are routing params
on many sites (GitHub `?ref=`, Substack, WordPress). Scope them to a
host allowlist or drop them from the generic list.

---

## P3 — low severity / cleanups

### 18. SMTP error classification by substring — Open

`crates/smtp-client/src/lib.rs:181-183`, `:246`, `:270` match
lowercase substrings of the error string. lettre 0.11 exposes
`Error::is_permanent()`, `is_transient()`, `is_client()`,
`status() -> Option<Code>`. Match on those (5xx → permanent,
4xx → transient, 535 / 534 → Auth).

### 19. IMAP MOVE fallback by `contains("BAD")` — Open

`crates/imap-client/src/backend.rs:968`. `async_imap::Error` has
`Bad(String)` and `No(String)` variants; match the variant.

### 20. `role_from_attributes` substring false positives — Open

`backend.rs:1441`. Matching `"sent"` as a substring makes
`\NonExistent` map to Sent. Compare whole attribute tokens
case-insensitively against `\Sent`, `\Drafts`, `\Junk`, `\Trash`,
`\Archive`, `\All`, `\Flagged`, `\Important`.

### 21. Missing dates fall back to `Utc::now()` — Open

`fetch_to_headers` (imap backend), `headers_from` (sync),
`email_to_headers` (jmap) use `Utc::now()` when the server gives no
date. Prefer INTERNALDATE / `receivedAt`, and make `date` an
`Option` or store a sentinel so these rows do not sort to the top
forever.

### 22. `.unwrap()` on `timestamp_opt` in row decoders — Open

`repos/drafts.rs:237-238`, `repos/history_sync.rs:301-305`. A
corrupt or out-of-range integer panics the IPC command. Map to
`StorageError::Decode`.

### 23. No backoff on repeated auth failure; token refresh storm — Open

`backend_factory::get_or_open` (`backend_factory.rs:80`) refreshes
the token per open; ten IDLE watchers at startup trigger ten
concurrent refreshes. With rotating-refresh-token providers only
one wins. Share a per-account `OnceCell`/`Mutex` around the refresh
so concurrent openers reuse one result, and add a short backoff
after an `Auth` failure.

### 24. Personal email in test fixtures — Open

`apps/desktop/src-tauri/src/tray.rs:315`, `:327` embed a
real-looking Gmail address. Replace with `user@example.com`.

### 25. Minor — Open

- `messages_open_in_window` window title shows the raw internal id.
- `messages_refresh_folder` (`commands/messages.rs:1553`) spawns an
  unbounded task per click; debounce or gate on an in-flight flag.
- `messages_thread` lazily fetches every body serially; batch.
- JMAP `update_flags` issues one round trip per (id, keyword) and
  `Email/get` per id; batch into one `Email/set` / `Email/get`.

---

## Suggested order of work

1. Items 1 and 0 (policy + build; small, unblock everything else).
2. Items 2 (both parts) and 3 (JMAP is unusable without them).
3. Items 4, 5, 6 (user-visible data correctness).
4. Items 8, 9, 7 (sync engine robustness).
5. Items 10, 11, then P2, then P3.

## Things that are fine (do not "fix")

PKCE + state handling in `qsl-auth`; header-injection guards and
Bcc stripping in `qsl-mime`; `TursoTx` orphan-transaction recovery;
UIDVALIDITY reset handling; attachment filename sanitising, the
launch-unsafe extension list and Zone.Identifier MOTW; the drafts
attachment-path allowlist; `accounts_remove` empty-id guard;
128-bit thread ids; `uid_chunks` batching of IMAP commands.
