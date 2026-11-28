# Implementation Plan: Incremental re-scan and in-place progress tracking

**Branch**: `009-incremental-rescan` · **Spec**: [spec.md](./spec.md) · **Date**: 2026-11-25

## Summary

Add a re-analysis that updates a machine's existing analysis **project in place** instead of minting a
new per-run folder, and that tracks remediation progress over time. It reuses the machinery that already
exists — the per-host report history (`<data-dir>/history/<ts>/report.json`, `report.Previous(hostID)`),
the diff that already classifies findings as new / persistent / resolved, and the operator marks keyed by
host — and extends it with: a stable per-host **project** location the operator re-scans, a new
**regressed** status, per-finding **first_seen / resolved_at** history, and a compact **progress ledger**.
The re-scan keeps the full detector coverage and the constitution's no-network, read-only guarantees;
"lightweight" means low-ceremony and in-place, not reduced scanning.

## Technical Context

- **Language/Version**: Go (single cross-platform binary — Principle II). No new runtime deps.
- **Primary building blocks (reused)**: `internal/cli/scan.go` (scan flow; today writes
  `<outDir>/<hostname>-<timestamp>`, line ~261), `internal/report/history.go`
  (`HistoryDir`, `SaveHistory`, `Previous(dataDir, hostID)`), `internal/cli/diff.go` +
  `pkg/reportschema` `DiffStatus` (new/persistent/resolved), `internal/marks` (false-positive/accepted,
  keyed by host), `pkg/reportschema/fixplan` (plan over open findings), `internal/outfs` (locked,
  own-dir-only writes).
- **Storage**: filesystem only. Report folders under the operator's output dir; per-host report
  history and marks under `<data-dir>`. This feature adds a **stable project pointer per host** and a
  **progress ledger**, both under the existing `<data-dir>` / output conventions. No database.
- **Schema**: `pkg/reportschema` `SchemaVersion` moves 1.4.0 → **1.5.0** (additive: per-finding
  status/history fields + the `regressed` diff status + a progress-history block). Older readers ignore
  unknown fields; `schemas/report.schema.json` updated.
- **Testing**: Go unit tests per package; the no-network import gate (`tests/nonet`) and the read-only
  / `outfscheck` gates must stay green; container/integration coverage for the re-scan loop.
- **Target platform**: the operator's own machine (Linux/macOS/Windows), same as the existing scan.
- **Project type**: single-project CLI tool (Option 1).
- **Performance goals**: a fix → re-scan → see-what's-left cycle under 3 minutes on a typical machine
  (SC-003); re-scan no slower than the initial analysis.
- **Constraints**: no network during analysis (Principle I); analysis is read-only (Principle III);
  writes confined to the tool's own output/data dirs (`outfs`); in-place update must be atomic
  (no half-written project on interruption — FR-009/SC-007).
- **Scale/scope**: thousands of findings per machine (the real report had ~7,479); the ledger and
  per-finding history must stay compact at that scale.

## Constitution Check

| Principle | Gate | Status |
|---|---|---|
| I — 100% local, zero remote (NON-NEGOTIABLE) | Re-scan makes no network calls | **PASS** — re-scan is the same detector pipeline; `tests/nonet` must stay green |
| III — Read-only analysis (NON-NEGOTIABLE) | Re-analysis only reads the machine; writes only to own output/data dirs | **PASS** — no Apply, no system modification; `outfscheck` must stay green |
| II — Single Go binary | No new binary, no new runtime deps | **PASS** |
| IV — Actionable remediation | Updated plan shows only still-open + regressed findings (FR-005) | **PASS** — reuses fixplan |
| VI — Structured, offline-consolidable reports | Schema stays additive (1.5.0), offline, fleet-compatible | **PASS** — unknown fields ignored by old readers |
| VII — Tool's own security | No new attack surface; same locked, own-dir writes | **PASS** |

No violations. No entries required in Complexity Tracking. Schema bump is additive and documented.

## Project Structure

### Documentation (this feature)

```
specs/009-incremental-rescan/
├── spec.md          # done
├── plan.md          # this file
├── research.md      # Phase 0
├── data-model.md    # Phase 1
├── quickstart.md    # Phase 1
├── contracts/
│   ├── rescan-cli.md        # the re-scan command/flag contract
│   └── report-schema-delta.md  # the additive 1.5.0 changes
└── checklists/requirements.md  # done
```

### Source Code (repository root) — touched areas

```
internal/cli/scan.go        # re-scan mode: resolve existing project by host, update in place
internal/report/history.go  # project pointer per host; progress ledger; first_seen/resolved_at carry-over
internal/report/            # status reconciliation (new/persistent/resolved/regressed/unverified)
internal/cli/diff.go        # add "regressed"; feed status reconciliation
pkg/reportschema/types.go   # SchemaVersion 1.5.0; FindingStatus/history + ProgressHistory
schemas/report.schema.json  # additive schema update
pkg/reportschema/fixplan/   # plan over still-open + regressed only (already open-only; confirm regressed included)
internal/marks/             # unchanged; verified to persist across re-scans
tests/nonet, tests/integration, tests/schema  # gates + re-scan loop coverage
```

## Complexity Tracking

None. The feature is additive over existing history/diff/marks machinery; no new dependency, process,
or constitutional exception is introduced.
