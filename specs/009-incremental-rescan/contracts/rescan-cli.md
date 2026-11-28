# Contract: re-scan command (009)

The re-scan is a low-ceremony, single action (FR-012) that updates the host's existing project in place.

## Invocation

Re-scan is the existing analysis invoked in **update mode**, resolving the project by host identity:

- `server-analytic scan --update` (preferred): re-analyze this machine and update its existing project
  in place instead of creating a new `<hostname>-<timestamp>` folder.
- With no existing project for the host, `--update` performs a first analysis and creates the project
  (FR-007) — same output as a normal scan, with progress history started.

Exact flag name/surface is confirmed in tasks; the contract is the behavior below.

## Behavior

| Input / state | Required outcome |
|---|---|
| Existing project for this host | Update it in place; **no new per-run folder** (FR-001, SC-001) |
| Finding no longer detected | `resolved`, `resolved_at` stamped (FR-002, SC-002) |
| Previously-resolved finding detected again | `regressed`, re-opened (FR-002, SC-005) |
| Condition not present before | `new` (FR-002) |
| Finding not re-checkable this run | `unverified`, never silently resolved (FR-008) |
| Finding marked false-positive/accepted | excluded; not counted open or resolved-by-fix (FR-003, SC-006) |
| Host identity ≠ project's | Do not update that project; refuse/redirect (FR-006) |
| Run interrupted | Prior project intact and readable; no partial update (FR-009, SC-007) |
| After the run | Plan/report show only still-open + regressed (FR-005); progress point appended (FR-004) |

## Guarantees (constitution)

- No network during the re-scan (Principle I) — `tests/nonet` stays green.
- Read-only analysis; writes confined to the tool's own output/data dirs (Principle III) —
  `outfscheck` stays green.

## Exit codes

Reuse the existing scan exit codes (runtime / locked / ok). A host/project mismatch is a distinct,
documented refusal, not a silent overwrite.
