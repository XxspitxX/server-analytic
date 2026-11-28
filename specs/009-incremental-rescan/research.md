# Research: Incremental re-scan (009)

No external unknowns (the analysis stays offline and read-only). Research resolves how to reuse the
existing history/diff/marks machinery and where the in-place state lives.

## R1 — Where the "project" lives, and in-place update

- **Decision**: Identify the project by **host identity** (the existing `host.HostID`, already used by
  `report.Previous(dataDir, hostID)` and by the marks store). The re-scan resolves the current project
  for the host and updates it; it does not create a new `<hostname>-<timestamp>` output folder per run.
  A stable per-host **project pointer** records the current report location and its progress ledger.
- **Rationale**: The host-keyed history and marks already exist; keying the project the same way avoids
  a second identity scheme and matches FR-006 (never overwrite another machine's project).
- **Alternatives**: (a) keep timestamped folders and only de-duplicate in the UI — rejected: still
  proliferates folders (violates FR-001); (b) a user-named project — rejected: host identity is
  automatic and already the diff/marks key.

## R2 — Finding status reconciliation (new / persistent / resolved / regressed / unverified)

- **Decision**: Extend the existing diff (new/persistent/resolved) with **regressed** (a finding that was
  resolved in a prior run and is detected again) and **unverified** (a finding whose status could not be
  re-checked this run, e.g. reduced privileges). Reconcile each re-scan against the prior project state,
  not just the immediately previous raw report.
- **Rationale**: FR-002/FR-008 and the regression edge case. "Resolved" already means "no longer
  detected"; "regressed" is the resolved→detected transition and must not read as a brand-new finding.
- **Alternatives**: treat a reappearing finding as "new" — rejected: loses the remediation story
  (SC-005); infer resolved on any missing finding including unverifiable ones — rejected: would falsely
  claim fixes (FR-008).

## R3 — Per-finding history (first_seen / resolved_at)

- **Decision**: Carry **first_seen** forward across re-scans and stamp **resolved_at** when a finding
  transitions to resolved (clear/adjust on regression). Stored additively on the finding.
- **Rationale**: FR-011/SC-004 need per-finding timing to show the remediation timeline.
- **Alternatives**: derive timings from the full history snapshots at read time — rejected: costly at
  ~7.5k findings and fragile if history is pruned.

## R4 — Progress ledger (compact)

- **Decision**: Append one **progress point** per re-scan: timestamp + counts (open / resolved / new /
  regressed), plus the per-finding status transitions of that run. Bounded size; no full per-run report
  copy in the ledger (the existing `history/` already keeps report snapshots if needed).
- **Rationale**: FR-004/SC-004 at scale; keeps the project light ("liviana").
- **Alternatives**: full snapshot per run in the ledger — rejected: unbounded growth at scale.

## R5 — "Lightweight" = low-ceremony, not reduced coverage

- **Decision**: The re-scan runs the **same detectors** with the **same coverage** and guarantees;
  "liviana" = a single action that updates the same project with a fast diff/progress view. A targeted
  "re-check only prior findings" mode is explicitly out of scope (noted in spec Assumptions).
- **Rationale**: Reducing coverage to gain speed would miss regressions/new issues — unacceptable for a
  security tool. Correctness over speed (Principle V — standards-based thoroughness).
- **Alternatives**: targeted re-check only — deferred as a future refinement.

## R6 — Atomic in-place update

- **Decision**: Build the updated project to a temporary location and swap it in atomically (the
  `internal/outfs` locked, own-dir write pattern already used), so an interruption leaves the prior
  project intact and readable.
- **Rationale**: FR-009/SC-007.
- **Alternatives**: in-place mutation of the live report — rejected: half-written project on crash.

## R7 — Marks persistence & no-network/read-only gates

- **Decision**: Reuse `internal/marks` as-is (host-keyed); verify by test that marks persist across
  re-scans and govern exclusion (FR-003/SC-006). The re-scan path adds **no** network calls and writes
  only to the tool's own dirs; the `tests/nonet` and `outfscheck` gates must stay green (Principles I/III).
- **Rationale**: Non-negotiable constitution gates.
- **Alternatives**: none.
