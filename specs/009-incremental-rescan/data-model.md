# Data Model: Incremental re-scan (009)

Additive over `pkg/reportschema` (SchemaVersion 1.4.0 → **1.5.0**). Old readers ignore unknown fields.

## Entity: Analysis Project (per host)

The living analysis for one machine. Not a new report format — a stable pointer + ledger over the
existing per-host report.

| Field | Type | Notes |
|---|---|---|
| host_id | string | project identity; matches the existing marks/history key (FR-006) |
| current_report | ref | the latest report for this host (updated in place, FR-001) |
| progress_history | ProgressPoint[] | one entry per re-scan (FR-004); bounded/compact (R4) |
| created_at | timestamp | first analysis for this host |
| updated_at | timestamp | last re-scan |

Rules: a re-scan with a non-matching `host_id` MUST NOT update this project (FR-006). If no project
exists for the host, the re-scan creates it (FR-007).

## Entity: Finding Status & History (additive on each finding)

| Field | Type | Values / Notes |
|---|---|---|
| status | string | `still_open` \| `resolved` \| `new` \| `regressed` \| `unverified` (FR-002/FR-008) |
| first_seen | timestamp | carried forward across re-scans (FR-011, R3) |
| resolved_at | timestamp? | set on transition to `resolved`; cleared/updated on `regressed` |
| last_checked | timestamp | the run that last verified this finding's status |

State transitions (per re-scan reconciliation, R2):

```
absent        --detected-->      new
new/still_open --detected-->     still_open
still_open    --not detected-->  resolved      (resolved_at = now)
resolved      --detected again-> regressed     (re-opened; resolved_at cleared)
any           --not re-checkable-> unverified  (never silently resolved, FR-008)
marked (fp/accepted) --any-->    excluded      (not counted open or resolved-by-fix, FR-003)
```

## Entity: Progress Point (one re-scan)

| Field | Type | Notes |
|---|---|---|
| at | timestamp | when the re-scan ran |
| open | int | still-open count after the run |
| resolved | int | cumulative or delta resolved (defined in contract; SC-004) |
| new | int | findings first seen this run |
| regressed | int | resolved→detected this run (SC-005) |
| transitions | small list | per-finding status changes this run (compact, R4) |

## Relationships

- An **Analysis Project** has many **Progress Points** (its history) and one **current_report**.
- The **current_report** carries the **Finding Status & History** fields on each finding.
- **Operator marks** (existing, host-keyed) are referenced, not duplicated; they override status to
  excluded (FR-003).

## Validation

- `status` ∈ the closed set above; `schemas/report.schema.json` enforces it (additive enum).
- `first_seen` never regresses in time across re-scans; `resolved_at` present iff the last status is
  `resolved`.
- `progress_history` bounded; counts in each ProgressPoint consistent with the report's finding statuses.
