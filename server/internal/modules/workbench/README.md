# Security workbenches

Migration 000097 separates task creation from interactive chat creation. Run
requests default to background tasks; only `conversation: true` enables a chat
entry. The choice participates in the idempotency hash and cannot be changed by
retrying a task request. Conversation list/detail/delete enforce this boundary
before pagination. Task execution, task detail, transcripts and findings remain
available independently. The migration preserves legacy operator-message
histories that were never claimed or queued for automatic execution; ambiguous
histories remain available from task detail because their origin was not stored.

The standalone CodeQL/Semgrep/Psalm feature has been retired. Its UI, APIs,
queue controller, engine adapters and installation scripts are removed. Saved
links to `/code-audit/static/` redirect to source projects. Overview counts only
AI audit runs and findings. Migrations 000092 and 000093 remain frozen and their
historical tables remain stored without an active reader or executor. Explicit
project deletion still reclaims these old scans and findings; their former
queue status cannot block deletion. See `docs/static-code-audit.md` for retention.

Phase one implements code audit projects, immutable ZIP revisions and ARTEX task
bindings. `internal_pentest` and `firmware_audit` are reserved kinds, not enabled
executors. Project ownership and organization attribution are fixed at creation.

All access is fenced by active default-tenant membership and project owner;
mutations require analyst/admin. Existing inventory remains deployment-shared.
Source and finding evidence stay private to the project owner. Code audit
findings never enter the organization vulnerability inventory. Never expose file contents through project list queries.

Application validates bounded archives and finding evidence. Repository owns
atomic project/asset/organization writes and task/run creation. Infrastructure
adapts immutable source reads and bundled skills to an allowlisted ARTEX policy.
No shell, MCP, custom tools, network or arbitrary local paths are installed in
this execution profile, including independent MainAgent sessions.

Published migrations 000086–000088 stay frozen. Migration 000089 changes both
finding projectors to retain code evidence only in project occurrences, without
inventory rows or risk links. Historical inventory rows remain physically stored
but are excluded from vulnerability list/detail/filter/statistics and platform
risk aggregates. Project findings use their task-local status, never the inventory
reviewed flag. Organization application-asset attribution is preserved.
See `docs/17-安全工作台架构与一期代码审计.md` for the contract.

The ASM AI conversation UI includes a code-audit Agent backed by the existing
immutable task/run binding. Its tools appear in the shared AI execution page;
project overview, code tasks and source projects retain their dedicated navigation. Independent MainAgent conversations use the
existing task session/lease tables and the same immutable run binding. Listing
and tool detail reads are scoped by workbench kind before pagination. Draft,
paused and completed code tasks are never auto-queued by conversational intents.
Migration 000087 adds the workbench task pagination index; 000086 stays frozen.

Migration 000088 adds project tombstones and persistent, task/revision-scoped
successful read receipts. Reclamation locks admission rows, rejects active
executions and physically removes source-file content; finding evidence and
audit history survive. Immutable-source DELETE is only permitted for a tombstoned
project. Do not edit 000086 or 000087. PostgreSQL vacuum reuses reclaimed space;
no blocking VACUUM FULL is issued by an HTTP request.

Report severity accepts the CodeAudit Chinese labels and stores canonical values.
Validation returns actionable field/range errors. Reports follow the embedded
CodeAudit report/snippet sections, preserve source-only verification and explicit
missing evidence, and support Markdown snapshots via the project run report API.
The original skill bundle stays byte-for-byte unchanged for existing run digests.
The platform PoC contract takes precedence over that bundle's curl examples:
new findings require HTTP raw requests in `http` Markdown blocks, or explicit
non-HTTP/missing-source explanations. Both finding submission and REPORT
checkpoint validation enforce this format. Skill reads include the platform
override without changing the archived bundle. The project response and report
export translate supported literal historical curl commands without executing
them or modifying evidence; dynamic shell expressions, file inputs and unsupported
options require a new source-backed PoC. Returning a completed conversation also
applies this presentation rule to its REPORT PoC sections, without rewriting
the saved checkpoint or earlier chat messages. No request is sent by formatting.

Authorized testing credentials remain verbatim in finding evidence, HTTP PoCs,
report exports and conversation output. Presentation no longer applies a blanket
credential redactor. Skill reads carry the current disclosure override while the
archived skill bytes and run digests stay unchanged. Missing or previously masked
values remain explicit gaps; no credentials or successful logins are invented.
Task constraints remain available, with only mandatory credential masking
superseded by the current runtime policy.

Project overview is a scoped read model, not a separate counter table. It deduplicates
fingerprints within each project across runs and uses the latest occurrence's
classification/severity, including historical disposed findings. One read-only
repeatable-read snapshot feeds complete summary/type counts and the paged project
table. Empty projects remain visible; deleted projects/tasks and unavailable
owners/organizations are excluded. Optional project scope uses the same ownership
check and returns not-found for inaccessible projects. Page changes never change
summary totals. Run counts include bound conversations and draft audit tasks.

Migration 000090 gives the code conversation entry its own deletion timestamp on
workbench_run. List/detail filter it before pagination; deletion locks project
access and then the task, revokes the independent reply lease and preserves the
source project, audit task and findings. MainAgent admission checks the timestamp
under its task lock, so deletion cannot race into a new reply. Ordinary chat keeps
its existing deletion behavior. The UI explains code audit retention explicitly.

Migration 000094 adds explicit, permanent task deletion through
`DELETE /v1/workbenchProjects/{project}/runs/{run}`. It is independent of chat
entry deletion and works after a chat has been hidden. The transaction locks
project authorization then task admission, rejects queued/live executions, and
removes the run, findings (including their reports), checkpoints, source-read
receipts, graph, activity, sessions and detailed model recordings. Source
revisions, project assets and other runs survive. Overview counts are recomputed
from remaining occurrences, including shared fingerprints across runs.

A small deletion receipt, containing IDs and counts only, authorizes DELETE-only
graph cleanup in its creating transaction; old receipts cannot bypass execution
fences. This also makes deletion retries idempotent and prevents a late retry of
the original creation request from resurrecting a deleted task. Transcripts, subagent files,
NOA archives and task work directories are reclaimed under the configured AI
data root. Reclamation waits for local sessions to finish flushing and retries
after failures or restarts. It never follows artifact symlinks outside that root.
LLM usage accounting and recording-generation tombstones remain; large recording
payloads are deleted. PostgreSQL autovacuum reuses freed database/TOAST space;
the API does not issue blocking VACUUM FULL or promise immediate database-file
shrinkage. Removing a task never automatically deletes other project tasks.

source_read accepts ranges larger than its response budget and returns complete
pages (200 lines / 64 KiB) with actual boundaries, requestedEndLine, hasMore,
nextStartLine and eof. Read receipts only cover returned lines; the next page
must be fetched before its lines can support a finding. A line too large to fit
is an explicit coverage gap, never a partially trusted read. Skill files/digests
remain unchanged.

Code audit is now a real `code_audit` catalog identity with its own prompt,
enabled flag, LLM binding and chat budgets. The shared chat obtains this entry
from the backend catalog. Its task-bound transcript retains the historical
MainAgent worker name; it no longer uses MainAgent's human-interface prompt.
Generic conversation creation rejects this identity because it requires an
immutable source binding. Static source capability boundaries still apply.

Migration 000091 stores eight audit checkpoints per task. `audit_workflow`
distinguishes audit/start/continue from question-only interaction, restores
saved phases, validates ordering and the final CodeAudit report, and records
reviewed/not_applicable/blocked coverage. Earlier revisions invalidate downstream
review/report. An incomplete audit automatically continues within the same
execution lease, cancellation context, deadline, transcript and total turn
budget. Each model turn receives the current durable phase and concrete next
action. After a batch of source checks or a premature stop, the model receives
a reminder to save a phase conclusion or describe specific remaining work.
Source tools remain available while a checkpoint is due; a phase reminder must
never reject a valid source read or force an unexamined chain to be marked reviewed.
Successful new source/tool work counts as progress before a checkpoint;
repeated identical requests, status polling, errors and prose do not.
Repeated stops without new evidence or checkpoint progress fail explicitly instead of
asking the user to approve each module or retrying indefinitely. Questions do
not restart an audit. Stopping/deletion revokes checkpoint writes along with
source reads; interrupted phase progress remains available to a later turn.
Checkpoint completion is reported coverage, not proof that every vulnerability
was found. Reports include the saved phase matrix and explicit coverage gaps.
Controlled audit chats bypass the generic tool-free empty-reply finalizer.
When all phases are saved, the chat returns the persisted REPORT content, so
an empty or planning-only last model message cannot hide the completed report.

Audit creation now accepts zero turn/time limits and all entry points default to
unlimited execution. Migration 000099 clears saved task deadlines and limits
without resuming tasks or changing findings. The final planner can finish after
workers checkpoint; there is no default 30-second settlement cutoff.

Interactive audit graph lineage is persisted independently of worker RunInfo.
`audit_workflow` registers the current phase's actual purpose as an intent under
the task's execution fence and returns `intentId`. Main-chat facts use that
purpose unless an explicit intent is supplied; worker facts default to their
worker intent unless a concrete intent is explicitly supplied. A finding accepts an explicit `intent_id`, otherwise its validated track
selects the audit purpose. The server's successfully read source excerpt is
saved as an observed supporting fact in the same transaction as the finding,
with intent→fact→finding edges. Additional `fact_ids` must be confirmed facts in
the same exploration. Invalid lineage rolls back the entire finding/fact write.
Writing a report does not itself prove the task's security goal.

For earlier audits that saved results without edges, the owner-scoped graph read
model can restore view-only purposes from explicit audit phases/tracks and
supporting facts from a finding's saved structured source evidence. It verifies
the bound revision, preserves existing producer/proof edges, and uses no timing
or similarity guesses. A historical fact is assigned only when its summary
explicitly starts with a recorded phase. Restored nodes have readOnly=true and
negative display IDs; they cannot be controlled as executable worker intents.
The UI labels evidence recovery. Graph reads do not modify findings, reports,
checkpoints, source data or original nodes/edges.

The default graph always retains all loaded branches, joins and shared facts.
The stage columns describe node roles, not a single execution pipeline. Hover
and selection highlight upstream/downstream evidence without filtering any
nodes or edges. Overview and readable zoom change only the viewport; polling
must not reset the user's zoom. Distinct edges use separate attachment ports.

Audit phases are coverage checkpoints, not a limit on exploration purposes.
Agents register concrete directions with add_intent and explicitly reference
intent_id/fact_ids. Different conclusions from one intent stay as separate
facts; an existing fact may support multiple findings and follow-up intents.
An explicit purpose takes precedence over the worker's default purpose, with
scope validation still enforced by the persistence layer. Phase intents remain
a compatibility fallback, never a reason to merge explicitly recorded purposes.
