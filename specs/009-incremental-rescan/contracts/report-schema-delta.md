# Contract: report schema delta 1.4.0 → 1.5.0 (009)

**Additive only.** Old readers ignore unknown fields; fleet consolidation (Principle VI) unaffected.

## On each finding (additive)

- `status`: enum `still_open | resolved | new | regressed | unverified`.
  Supersedes the narrower `diff_status` (new/persistent/resolved) by adding `regressed`/`unverified`;
  `diff_status` kept for backward compatibility during transition.
- `first_seen`: timestamp, carried forward across re-scans.
- `resolved_at`: timestamp, present iff the current `status == resolved`.
- `last_checked`: timestamp of the run that last verified this finding.

## New top-level block: progress history

- `progress_history`: array of progress points, each:
  - `at`: timestamp
  - `open`, `resolved`, `new`, `regressed`: integers
  - `transitions`: compact list of `{finding_id, from, to}`

## Versioning

- `schema_version` becomes `1.5.0`.
- `schemas/report.schema.json`: add the finding fields, the `status` enum, and the `progress_history`
  definition; existing required fields unchanged.
- `tests/schema` adds coverage for the new fields and enum; existing schema tests stay green.

## Compatibility

- A 1.4.0 reader opening a 1.5.0 report sees all prior fields and ignores the new ones.
- Operator marks (`evidence.operator_mark`, false_positive/accepted) are unchanged and continue to
  override status to excluded.
