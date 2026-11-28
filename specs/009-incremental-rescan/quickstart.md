# Quickstart / Validation: Incremental re-scan (009)

Validates the feature end-to-end against the spec. No network; read-only analysis. Run on a test
machine you control.

## Prerequisites

- A built `server-analytic` binary (`make build`).
- An initial analysis already generated for this machine (the project to update).

## Scenario 1 — In-place update, no new folder (US1, FR-001, SC-001)

1. Note the output dir's folder count after the initial analysis.
2. Run the re-scan in update mode.
3. **Expect**: the existing project is updated; the output-dir folder count is unchanged (no new
   `<hostname>-<timestamp>`); each prior finding is labelled still_open / resolved / new / regressed.

## Scenario 2 — Fix then re-scan shows resolved (SC-002)

1. Fix one finding (remove the offending condition).
2. Re-scan.
3. **Expect**: that finding's `status == resolved` with `resolved_at` set; the plan no longer lists it.

## Scenario 3 — Progress over time (US2, FR-004, SC-004)

1. Across ≥3 re-scans, fix a finding between each.
2. **Expect**: `progress_history` gains one point per run; open count falls and resolved rises matching
   the actual fixes, with no drift.

## Scenario 4 — Regression detected (SC-005)

1. Re-introduce a previously-resolved condition; re-scan.
2. **Expect**: the finding is `regressed` and re-opened (not counted as `new`).

## Scenario 5 — Marks persist (FR-003, SC-006)

1. Mark a finding false-positive; re-scan several times.
2. **Expect**: it stays excluded every run — never counted as open or resolved-by-fix.

## Scenario 6 — Unverified, not falsely resolved (FR-008)

1. Run the re-scan with reduced privileges so some findings cannot be re-checked.
2. **Expect**: those findings are `unverified`, not silently `resolved`.

## Scenario 7 — Interruption safety (FR-009, SC-007)

1. Interrupt a re-scan mid-run.
2. **Expect**: the prior project is still readable and intact; no half-written project.

## Gate checks (must stay green)

- `go test -tags integration ./tests/nonet/ ./tests/schema/` — no-network imports + schema.
- `make lint` (incl. `outfscheck`) — writes stay in the tool's own dirs; analysis stays read-only.
- Cross-check: a fix → re-scan → see-what's-left cycle completes under 3 minutes on a typical machine
  (SC-003).
