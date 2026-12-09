# Firmware static analysis workbench

Owner/tenant-scoped firmware projects bind immutable uploaded images to ARTEX
tasks. The `firmware_audit` catalog entry uses the shared chat transport, a
dedicated WorkbenchPolicy, and its own evidence, baseline results and reports.
Generic MCP, shell, network, custom skills and other workbench tools are replaced
by an explicit static tool list. Task turn/time budgets are zero (unlimited).

Images are streamed to private disk storage, never stored in PostgreSQL BYTEA.
Each tool invocation runs in a disposable Docker container with no network,
read-only root filesystem, no capabilities and a read-only image mount. Only its
task's work directory is writable. No uploaded executable, script or PoC runs.
REA uses a fresh STDIO connection with Ghidra; per-binary owned checkpoints
avoid sharing active targets across workers. Agents can select REA, direct
Ghidra Headless, or automatic fallback, and prepare a byte-preserving synthetic
ELF load model for raw RISC-V images, or discover any installed Ghidra processor
and prepare a raw memory/context model. Format handlers expose dependency
readiness, and agents can carve candidate regions before extraction. Model assumptions and source/derived
hashes accompany subsequent observations; synthetic permissions and ELF flags
are never original-firmware hardening evidence. Missing engines and unrecovered
code remain explicit coverage gaps without terminating other analysis paths.

Evidence is immutable and scoped to a run. Findings and pass/fail checks must
reference actual evidence from that run; tool failures cannot justify a pass.
The versioned IoT baseline records unassessed/unknown/pass/fail/not_applicable.
Standard mappings are reviewable thematic mappings, not certification claims.
EN 18031 applicability and exact licensed clauses require product context and
standards review; CRA lifecycle obligations also require non-firmware evidence.
Reports are generated from persisted facts, checks and findings in the agreed
six-section format. All reproduction material is explicitly unexecuted.

OS-03 and SECRET-01 assess credential risks without requiring masked evidence.
Reports and conversations may preserve actual target credentials with their
source locations for manual verification. The shared Agent runtime overrides
historical mandatory masking instructions while retaining other task constraints.
Unknown values and credential validity remain evidence gaps, not inferred facts.

Baseline 1.1 requires a persisted memory-safety review for Wi-Fi, BLE, other
radio, network/client, Web, OTA/file, local/hardware and binary input surfaces.
`firmware_workflow` returns pending surfaces on the first analysis; the Agent
chooses static tools and records input/length/capacity/write/bounds/arithmetic/
lifetime paths with `firmware_memory_review`. Code evidence is required for
analyzed paths; blocked reviews require actual recovery/query attempts. A
complete matrix of unknown baseline results alone cannot generate a final
report. Blocked/unknown/risk paths cannot support a passing memory check.
Reviews are stored under `analysis.memorySafety` with revision invalidation;
profile updates merge without erasing them. Existing 1.0 tasks remain resumable.

Main-chat facts and findings require their actual `intent_id`, including the
firmware finding adapter (a chat has no worker intent in RunInfo). Firmware
findings also require `fact_ids`: confirmed facts in the same exploration.
Fact-to-finding/hint links commit atomically with the result. The workflow
registers the actual task goal on start; only explicit evidence can prove it,
and firmware completion still requires a saved report and memory coverage.

The graph uses six semantic columns: start, goal, intent, fact, finding/hint,
end. Task-scope links and end aggregation are labelled presentation relations,
not evidence or proof. Actual branching, shared evidence and proof links remain
available. Execution status combines task state and independent main-chat leases
and final messages. A failed/stopped/unproven execution still ends; active and
paused execution shows a pending end. Hover changes only highlighting, never
layout or edge stacking. Metadata polling preserves positions and viewport.

Projects expose explicit detail links and dedicated run/report pages. Chat
conversation DTOs carry the bound project/run for direct report navigation.
`GET .../runs/{run}/report?draft=true` can export an unfinished snapshot marked
as a draft; it neither creates a final report nor changes stored conclusions.
The export verifies the revision after dependent reads and retains owner scope.

Markdown downloads and on-demand previews render the current six-section
template from a revision-checked snapshot, including historical saved reports;
export never rewrites stored audit facts or report completion state. The memory
safety review remains an analysis requirement and workbench view, but its
internal coverage section is excluded from delivered reports. Bare HTTP/PoC
material uses fenced code blocks. Reports retain the compliance summary and
finding-specific evidence; detailed compliance reasons/standard mappings and
the raw tool evidence index remain in the workbench instead of report appendices.
The report opening omits the stage-delivery banner, pending-work count and
delivery reason. Section six retains concise material limitations and stage
status, excluding the component/candidate review log. Chat completion returns
finding summaries, unresolved Wi-Fi/HTTP memory risks and a report link instead
of repeating the full report. Evidence and completion gates are unchanged.

Each exported finding retains its original structured evidence and includes the
full saved Markdown report shown in the AI task's finding detail. Reports and
their evidence versions are read together through the recorded graph finding ID
and the authorized run's task ID, never matched by title. Later report edits are
visible on the next export, including historical audits, without regenerating
analysis or rewriting saved facts. Missing reports keep the structured detail;
outdated reports retain the same evidence-version warning as the task view.
Markdown and PDF use this shared rendering path.

`GET .../runs/{run}/report?format=pdf` downloads the same report as a UTF-8-named
PDF attachment; `draft=true` retains explicit draft labeling for both formats.
The infrastructure renderer uses Goldmark GFM and a local Chromium/Chrome
process with A4 CSS, CJK fonts, selectable text and page numbers. Raw HTML is
disabled and CSP prevents scripts, images and external resource requests. Each
export uses a private temporary profile, cleaned after success/failure; process
groups are cancelled on timeout. Two concurrent renderers and a 90-second
deadline bound PDF work independently of Agent budgets. `SKYSHIELD_REPORT_BROWSER`
can select the installed browser. Docker includes Chromium and `fonts-noto-cjk`;
local installations need Chrome/Chromium and CJK fonts. Missing dependencies
return an actionable error while Markdown export remains available.

See `docs/19-固件安全工作台.md` and `tools/firmware/README.md` for deployment,
engine versions, operational limits and validation.

The project overview follows the code-audit overview: project/risk totals,
severity and category distributions, and a paginated per-project risk table.
It does not fetch or display tool capabilities or baseline check ranges.
`GET /v1/firmwareOverview` accepts page/pageSize and optional projectId. One
owner/tenant-scoped read-only repeatable-read snapshot feeds the complete
summary, categories and paged rows; empty projects remain visible. Repeated
findings of one immutable image are deduplicated by fingerprint, taking the
latest severity. Findings in different images remain separate. Project detail
counts use the same deduplication rule. Baseline category IDs are presented as
their recorded risk categories, without exposing evidence or report contents.
Deleted projects/tasks and unavailable owners/organizations are excluded.

Migration 000101 adds owner-scoped permanent deletion of individual firmware
runs (`DELETE /firmwareProjects/:project/runs/:run`, also `/firmwareTasks/:task`)
and project contents. Project/task list and detail pages expose confirmation
with the exact deletion scope. Queued/live executions reject deletion. The
project lock precedes task admission locks; a busy child rolls back the whole
project deletion. Run deletion preserves uploaded images and other runs;
project deletion removes all images and runs. Findings, evidence, checks,
reports, graphs, chat/activity and sealed model recordings are purged atomically.
Minimal deletion receipts, project identity and usage accounting remain.
Receipts prevent stale create requests from resurrecting deleted tasks and
permit DELETE-only graph cleanup within the authorized transaction.

Files include firmware runs (unpack/carve/REA/Ghidra state), task work folders,
transcripts/subagents and NOA archives. Cleanup uses configured data roots and
rejects symlinked parent directories. Successful responses report
`cleanupPending`; failed cleanup or writers still flushing leave durable work
for the ten-second reconciler and restart recovery. Uploads are tracked until
storage completes so project cleanup cannot race a late upload. Database
space is reused by PostgreSQL vacuum; no manual VACUUM FULL is triggered.


Baseline 1.2 adds deterministic component/credential triage, a durable
`analysis.auditCoverage` queue, per-turn pending-work reminders, and a final
review bound to the current run revision. Queries close only on actual tool
results; candidates/components require matching artifact evidence and contextual
or code review. Failed decompilation schedules recovery rather than silently
ending that analysis. Resumed legacy runs reconstruct extraction roots and
reopen previously blocked memory surfaces without erasing old evidence.
`disassemble`, `security_map` and `recover_function` use the private Ghidra
project; no original bytes or runtime process are modified. REA list results
are normalized, cached and paged independently of raw-evidence reads.

Reports and goal completion require current coverage review as well as the
baseline and memory matrix. Blocked work is explicitly partial coverage, not
proof of safety. The queue does not impose a turn, token or tool-call budget.
See the ARTEX-IOT comparison in the existing design document for the adopted
component-first approach and the distinction between touched and reviewed code.

`firmware_report` defaults to final delivery with those completion gates. An
explicit `mode=partial` and concrete `reason` saves a revision-bound stage report
from the current evidence, findings and check matrix, retaining every pending
item and labelling unchecked/unfinished work. It does not satisfy goal proof.
Repeated end-of-chat attempts with no local or persisted progress also settle
with a stage report instead of losing the answer to a generic stall error.
Starting analysis again invalidates the checkpoint and resumes the same queue.
New triage evidence uses the durable queue IDs; parser-local cached IDs are
retained as `scanId`. Historical evidence remains unchanged.

Protocol/memory discovery scans Wi-Fi frame, HTTP request and memory-write
literals alongside credentials. Exact repeated literals are grouped per file;
binary candidates schedule mapped string searches, all reference pages and
function analysis (or disassembly when no function is recovered). These are
unverified leads, never findings based on a symbol/string alone. Known code
paths and recovery take priority over generic enumeration. Raw firmware must
first acquire an evidence-based load model; file offsets are not addresses.
The triage cache includes the scanner version. Explicitly resuming an older
run refreshes discovery pages once and reopens Wi-Fi/Web/binary memory reviews,
preserving earlier evidence, findings and candidate dispositions.

Shared tool paging uses measured provider input usage (including cached tokens)
when available and estimates only when usage is absent. A larger bytes-based
estimate must not permanently squeeze long audit sessions into tiny pages while
the compactor still sees adequate model context. Output reservation, safety
margin, snapshot pagination and unread-range tracking remain in effect.

## Firmware vulnerability inventory

`/firmware-audit/vulnerabilities/` lists owner/tenant-scoped risks across firmware
projects. Migration 000105 backfills one stable management ID per immutable image
and fingerprint; new persisted findings register through a small insert trigger.
Lists use the newest occurrence, and filters are applied after deduplication.
The same read-only repeatable-read snapshot supplies rows, review/severity totals
and options. Search treats SQL wildcard characters literally. CSV export covers
all matching rows independently of the current page and neutralizes formula cells.

Details retain paged occurrence history, original finding data, scoped evidence
and the existing Markdown/PDF report links. Review and deletion only update the
management record. They never change findings, analysis coverage, report revisions,
project-overview counts or the shared asset vulnerability inventory. Repeated
findings preserve human review and deletion tombstones. Deleting all originating
tasks hides the inventory entry; deleting its image cascades management metadata.

Batch writes validate every selected ID before changing anything, require an
analyst/admin membership and lock projects in the same order as project deletion.
All reads, histories and exports require active project ownership, organization,
tenant, user and membership. Firmware integration tests cover new inserts,
backfill, latest-severity filtering, history isolation, atomic batch failure,
viewer restrictions, CSV export and preservation of original evidence.
