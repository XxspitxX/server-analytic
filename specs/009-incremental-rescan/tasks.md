---
description: "Task list for feature 009 — Incremental re-scan and in-place progress tracking"
---

# Tasks: Incremental re-scan and in-place progress tracking

**Input**: Design documents from `/specs/009-incremental-rescan/`

**Prerequisites**: plan.md, spec.md, research.md, data-model.md, contracts/rescan-cli.md, contracts/report-schema-delta.md, quickstart.md

**Tests**: Included. This is a security tool whose correctness (status reconciliation, atomic update) and
constitution gates (no-network, read-only, schema) are non-negotiable, so targeted tests are part of each
story. They are not exhaustive per-function TDD — they target the behaviors the spec makes measurable.

**Organization**: Tasks are grouped by user story (US1 P1, US2 P2, US3 P3) so each can be implemented and
tested independently.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: Can run in parallel (different files, no dependencies on incomplete tasks)
- **[Story]**: US1 / US2 / US3 (Setup, Foundational, Polish carry no story label)
- Exact file paths are included. `pkg/reportschema` is a separate Go module (own `go.mod`).

## Constitution guardrails (apply to every task)

- **Principle I** — no network during analysis; the `tests/nonet` import gate MUST stay green (FR-010).
- **Principle III** — analysis is read-only; writes confined to the tool's own dirs via `internal/outfs`;
  `outfscheck` MUST stay green (FR-010).
- **Schema** — all report changes are **additive** 1.4.0 → **1.5.0**; old readers ignore unknown fields.

---

## Phase 1: Setup (Shared Infrastructure)

**Purpose**: Confirm the baseline builds and gates are green before touching anything.

- [X] T001 Run `make build` and `make lint` from repo root to confirm a clean baseline, and record the current `SchemaVersion` in `pkg/reportschema/types.go` as the 1.4.0 starting point.
- [X] T002 Run the existing gates (`go test -tags integration ./tests/nonet/ ./tests/schema/` and `outfscheck`) and confirm all green, so later regressions are attributable to this feature.

---

## Phase 2: Foundational (Blocking Prerequisites)

**Purpose**: The additive 1.5.0 schema and the status vocabulary that every user story depends on. These
are the shared data shapes — no user story can be reconciled, tracked, or reported without them.

**⚠️ CRITICAL**: No user story work (Phase 3+) can begin until this phase is complete.

- [X] T003 In `pkg/reportschema/types.go`, add the `FindingStatus` type as a closed enum with exactly the values `still_open | resolved | new | regressed | unverified` (data-model.md: "status ∈ the closed set"), and bump `SchemaVersion` to `1.5.0`.
- [X] T004 In `pkg/reportschema/types.go`, add the additive per-finding history fields: `status` (FindingStatus), `first_seen` (timestamp), `resolved_at` (timestamp, optional), `last_checked` (timestamp) — keeping the existing `diff_status` field for backward compatibility during transition (contracts/report-schema-delta.md).
- [X] T005 In `pkg/reportschema/types.go`, add the top-level `ProgressHistory` block: an array of `ProgressPoint{ at (timestamp), open, resolved, new, regressed (ints), transitions ([]{finding_id, from, to}) }` (data-model.md "Progress Point"; contracts/report-schema-delta.md).
- [X] T006 Update `schemas/report.schema.json` additively: add the four finding fields, the `status` enum (exact closed set from T003), and the `progress_history` definition; leave existing `required` fields unchanged so a 1.4.0 reader still validates (contracts/report-schema-delta.md).
- [X] T007 In `tests/schema/`, add coverage asserting: the `status` enum accepts only the five values and rejects others; `progress_history` validates; and an existing 1.4.0 fixture still passes (additive compatibility). Existing schema tests stay green.

**Checkpoint**: Schema 1.5.0 types and validation exist and are additive. User stories can begin.

---

## Phase 3: User Story 1 - Re-scan updates the same project in place (Priority: P1) 🎯 MVP

**Goal**: One re-scan refreshes the machine's existing project in place (no new `<hostname>-<timestamp>`
folder), reclassifying every prior finding as still-open / resolved / new / regressed, atomically.

**Independent Test**: Generate an initial analysis, run a re-scan on the same machine, confirm (a) no new
per-run folder, (b) the existing project is updated, (c) each prior finding is labelled still-open /
resolved / new / regressed.

### Tests for User Story 1

- [X] T008 [P] [US1] Reconciliation unit test in `internal/report/history_test.go`: absent→detected = `new`; still_open→detected = `still_open`; still_open→not-detected = `resolved` with `resolved_at` set; resolved→detected-again = `regressed` with `resolved_at` cleared; not-re-checkable = `unverified` (never silently resolved, FR-008). Assert `first_seen` never regresses in time across runs (data-model.md validation).
- [X] T009 [P] [US1] In-place update test in `internal/cli/scan_test.go` (or a new `internal/cli/rescan_test.go`): after a re-scan, the output-dir per-run folder count is unchanged — no new `<hostname>-<timestamp>` (FR-001, SC-001) — and the existing project reflects the new state.
- [X] T010 [P] [US1] Host-identity test: a re-scan whose `HostID` does not match the project's MUST NOT overwrite it (FR-006); with no project for the host, `--update` creates it (FR-007).
- [X] T011 [P] [US1] Atomic-update test in `internal/outfs` / scan: an interruption mid-update leaves the prior project intact and readable, with no half-written project (FR-009, SC-007).

### Implementation for User Story 1

- [X] T012 [US1] In `internal/report/history.go`, add a stable per-host **project pointer** that records the current report location and is resolved by `HostID` (same key as `report.Previous(dataDir, hostID)` and the marks store) — the project the re-scan updates (research.md R1; data-model.md "Analysis Project": `host_id`, `current_report`, `created_at`, `updated_at`).
- [X] T013 [US1] In `internal/report/` (new `reconcile.go` or within `history.go`), implement status reconciliation against the prior project state producing exactly one of `still_open | resolved | new | regressed | unverified` per finding (FR-002, FR-008; research.md R2), carrying `first_seen` forward and stamping/clearing `resolved_at` on the transitions from T008.
- [X] T014 [US1] In `internal/cli/diff.go`, extend the diff to emit `regressed` (resolved→detected-again) and feed the reconciliation from T013, so a reappearing finding is not read as `new` (research.md R2, Edge Case "Regression").
- [X] T015 [US1] In `internal/cli/scan.go` (today writes `<outDir>/<hostname>-<timestamp>` ~line 261), add **update mode**: resolve the host's existing project (T012), run the same detectors, reconcile (T013/T014), and update the project **in place** instead of minting a per-run folder (FR-001). With no existing project, create it (FR-007). On host mismatch, refuse/redirect rather than overwrite (FR-006).
- [X] T016 [US1] Make the in-place update **atomic** using the existing `internal/outfs` locked, own-dir temp-then-swap pattern, so an interruption leaves the prior project readable (FR-009, SC-007; research.md R6).

**Checkpoint**: US1 is functional — a single re-scan updates the same project in place with correct
still-open / resolved / new / regressed classification and never corrupts another machine's project. MVP.

---

## Phase 4: User Story 2 - Progress tracking as remediation proceeds (Priority: P2)

**Goal**: Each re-scan appends a compact progress point and maintains per-finding first-seen /
resolved-at timing, so progress accumulates visibly inside the same project; marks stay excluded.

**Independent Test**: Run several re-scans fixing findings between them; confirm the project shows a
progress history (per run: open/resolved/new/regressed counts) and per-finding first-seen / resolved-at
timestamps consistent with the actual fixes.

### Tests for User Story 2

- [X] T017 [P] [US2] Progress-ledger test in `internal/report/history_test.go`: across ≥5 re-scans fixing findings between runs, `progress_history` gains one point per run and open/resolved counts match the actual fixes with no drift (FR-004, SC-004); the ledger stays bounded/compact at scale (research.md R4).
- [X] T018 [P] [US2] Regression-counting test: a resolved finding that reappears is counted under `regressed` (not `new`) in that run's progress point and re-opened (FR-002, SC-005).
- [X] T019 [P] [US2] Marks-persistence test in `internal/report/marks_test.go` (or `internal/marks`): a finding marked false-positive/accepted stays excluded across re-scans and is never counted as open or resolved-by-fix (FR-003, SC-006).

### Implementation for User Story 2

- [X] T020 [US2] In `internal/report/history.go`, append one **ProgressPoint** per re-scan (timestamp + open/resolved/new/regressed counts + the run's per-finding transitions) to the project's progress history; keep it compact — summaries and transitions only, not a full per-run snapshot (FR-004; research.md R4). Enforce the invariant that each point's counts are consistent with the report's finding statuses (data-model.md validation).
- [X] T021 [US2] In the reconciliation path (`internal/report/reconcile.go` from T013), persist per-finding `first_seen` (carried forward, never regressing) and `resolved_at` (present iff current status is `resolved`; cleared on `regressed`) so the operator can see when each finding was first seen and when resolved/regressed (FR-011; data-model.md validation).
- [X] T022 [US2] Confirm `internal/marks` (host-keyed, unchanged) is applied during reconciliation so marked findings resolve to `excluded` and are omitted from both open and resolved-by-fix counts in the progress point (FR-003; research.md R7).

**Checkpoint**: US1 + US2 both work — the project is now a living remediation record with a trustworthy
progress history, correct regression accounting, and persistent operator marks.

---

## Phase 5: User Story 3 - Lightweight, fast iteration (Priority: P3)

**Goal**: The re-scan is a single low-ceremony action, and the updated plan/report show only still-open +
regressed findings, so the fix → re-scan → see-what's-left loop is fast.

**Independent Test**: During a remediation session, run the re-scan repeatedly; confirm each run is one
action (no new folder) and the resulting plan lists only still-open findings and regressions.

### Tests for User Story 3

- [X] T023 [P] [US3] Plan-contents test in `internal/report/fixplan_html_test.go` (and/or `pkg/reportschema/fixplan`): after a re-scan with some findings resolved, the remediation plan lists only still-open + regressed findings, not resolved ones (FR-005, SC-002).
- [X] T024 [P] [US3] CLI contract test in `internal/cli/scan_test.go`: `scan --update` is a single invocation that updates the host's project in place and starts a progress point (contracts/rescan-cli.md behavior table); a host/project mismatch is a distinct documented refusal, not a silent overwrite.

### Implementation for User Story 3

- [X] T025 [US3] In `internal/cli/scan.go`, expose the re-scan as a single low-ceremony flag `scan --update` (FR-012; contracts/rescan-cli.md), reusing the existing scan exit codes (runtime / locked / ok) and adding a distinct exit/refusal for host-project mismatch.
- [X] T026 [US3] In `pkg/reportschema/fixplan/`, confirm the plan is built over **still-open + regressed** findings (today open-only — ensure `regressed` is included and resolved/excluded are omitted) so the post-re-scan plan reflects only current state (FR-005).
- [X] T027 [US3] Ensure the updated report/plan rendering (`internal/report/html.go`, `internal/report/json.go`) surfaces status, first_seen/resolved_at, and the progress history additively, so a re-scan's output shows current state without resurfacing resolved items (FR-005, FR-011).

**Checkpoint**: All three user stories are independently functional — in-place update, progress tracking,
and a fast one-action loop that shows only what's left.

---

## Phase 6: Polish & Cross-Cutting Concerns

**Purpose**: Lock the constitution gates and validate end-to-end.

- [X] T028 [P] Confirm the `tests/nonet` import gate stays green — the re-scan path adds no network calls (FR-010, Principle I).
- [X] T029 [P] Confirm `make lint` incl. `outfscheck` stays green — all new writes (project pointer, ledger, atomic swap) are confined to the tool's own output/data dirs (FR-010, Principle III).
- [X] T030 Add/confirm `tests/integration` coverage for the full re-scan loop (initial analysis → fix → `--update` → see-what's-left), asserting no new per-run folder and a progress point per run.
- [X] T031 [P] Update `docs/` and `README.md` with the `scan --update` re-scan workflow, the new statuses (incl. `regressed`/`unverified`), and the 1.5.0 additive schema note.
- [X] T032 Run the `quickstart.md` validation scenarios 1–7 end-to-end and confirm each expected outcome, plus the SC-003 "under 3 minutes" fix → re-scan → see-what's-left cross-check.

---

## Dependencies & Execution Order

### Phase Dependencies

- **Setup (Phase 1)**: No dependencies — start immediately.
- **Foundational (Phase 2)**: Depends on Setup. **BLOCKS all user stories** (schema 1.5.0 + status enum).
- **User Stories (Phase 3–5)**: All depend on Foundational.
  - US1 (P1) is the MVP and also lays the reconciliation + project-pointer base.
  - US2 (P2) builds on US1's reconciliation (`first_seen`/`resolved_at`, progress ledger).
  - US3 (P3) builds on US1's update mode (CLI flag + plan filtering).
- **Polish (Phase 6)**: Depends on the desired user stories being complete.

### User Story Dependencies

- **US1 (P1)**: After Foundational. Independent; delivers the in-place re-scan on its own.
- **US2 (P2)**: After Foundational; uses US1's reconciliation/project pointer (T012–T014) — plan US1 first.
- **US3 (P3)**: After Foundational; uses US1's update mode (T015) and reconciliation — plan US1 first.

### Within Each User Story

- Tests are written to fail first, then implementation makes them pass.
- Schema/types (Phase 2) before reconciliation; reconciliation (T013) before progress ledger (T020) and
  plan filtering (T026); project pointer (T012) before update mode (T015).

### Parallel Opportunities

- Setup T001/T002 are sequential (baseline, then gates).
- Foundational: T003→T004→T005 touch the same `types.go` (sequential); T006 (schema json) and T007
  (schema tests) follow; T006 and the test authoring can overlap once T003–T005 land.
- US1 tests T008–T011 are all `[P]` (different files). US2 tests T017–T019 `[P]`. US3 tests T023–T024 `[P]`.
- Polish T028, T029, T031 are `[P]` (independent gates/docs).
- Across stories: once Foundational is done, US2 and US3 can proceed in parallel with US1 only if staffed
  to coordinate on `scan.go`/`history.go`; otherwise run US1 → US2 → US3 in priority order.

---

## Parallel Example: User Story 1 tests

```bash
# Launch US1's independent test tasks together (different files):
Task: "Reconciliation unit test in internal/report/history_test.go"   # T008
Task: "In-place / no-new-folder test in internal/cli/rescan_test.go"   # T009
Task: "Host-identity mismatch + first-run create test"                 # T010
Task: "Atomic-update interruption test in internal/outfs"              # T011
```

---

## Implementation Strategy

### MVP First (User Story 1 only)

1. Phase 1: Setup (baseline + gates green).
2. Phase 2: Foundational (schema 1.5.0 + status enum) — CRITICAL, blocks all stories.
3. Phase 3: User Story 1 (in-place re-scan + reconciliation + atomic update).
4. **STOP and VALIDATE**: run T008–T011 and quickstart Scenario 1 — one living project per machine, no
   new folders, correct classification.
5. Ship as MVP.

### Incremental Delivery

1. Setup + Foundational → schema ready.
2. US1 → in-place re-scan (MVP) → validate → ship.
3. US2 → progress history + per-finding timing → validate → ship.
4. US3 → one-action flag + plan shows only what's left → validate → ship.
5. Polish → gates + quickstart + docs.

---

## Notes

- `[P]` = different files, no dependencies.
- `[Story]` label maps each task to US1/US2/US3 for traceability.
- `pkg/reportschema` is its own Go module — edit and test it within that module.
- Keep every change additive (1.5.0) and within the no-network / read-only / own-dir-writes guardrails.
- Verify tests fail before implementing; commit after each task or logical group (only when the operator
  asks to commit).
