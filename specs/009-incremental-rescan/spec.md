# Feature Specification: Incremental re-scan and in-place progress tracking

**Feature Branch**: `009-incremental-rescan`

**Created**: 2026-11-25

**Status**: Draft

**Input**: User description: "Quiero que tengamos una herramienta liviana, para que pueda ir analizando de nuevo, después de haber generado, y que actualice el proyecto que usa, para no crear otro folder; desde ahí quiero que se vaya actualizando a la medida que voy solucionando."

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Re-scan updates the same project in place (Priority: P1)

After the operator has generated an initial analysis for their machine, they fix some findings and want to check again. They run a re-analysis and it **refreshes the existing analysis for that same machine** — the same project — instead of creating a new timestamped folder every time. Each finding from before is re-classified against the new state, so the operator immediately sees what is now resolved, what is still open, and what is new.

**Why this priority**: This is the core of the request ("que actualice el proyecto que usa, para no crear otro folder"). Without it, every re-scan spawns a new folder and the operator has to compare reports by hand. It delivers value on its own: one living project per machine that reflects the current state.

**Independent Test**: Generate an initial analysis, then run a re-scan on the same machine and confirm (a) no new per-run folder is created, (b) the existing project is updated, and (c) each prior finding is labelled still-open, resolved, new, or regressed.

**Acceptance Scenarios**:

1. **Given** an existing analysis project for this machine, **When** the operator runs a re-scan, **Then** that same project is updated and no new per-run folder is created.
2. **Given** a finding that the operator has fixed, **When** the re-scan runs, **Then** that finding is shown as resolved in the updated project.
3. **Given** a condition that did not exist before, **When** the re-scan runs, **Then** it appears as a new finding in the same project.

---

### User Story 2 - Progress tracking as remediation proceeds (Priority: P2)

The operator fixes issues over several sessions and wants to see progress accumulate. Each re-scan records a progress point, so the operator can see the open count going down and the resolved count going up over time, and can tell for each finding when it was first seen and when it was resolved — all inside the same project.

**Why this priority**: Directly answers "desde ahí quiero que se vaya actualizando a la medida que voy solucionando." It turns the project into a living record of remediation rather than disconnected snapshots.

**Independent Test**: Run several re-scans while fixing findings between them, and confirm the project shows a progress history (per run: counts of open/resolved/new/regressed) and per-finding first-seen / resolved-at timestamps consistent with the actual fixes.

**Acceptance Scenarios**:

1. **Given** two findings fixed across two re-scans, **When** the operator views the project, **Then** the progress history shows the open count dropping by two and the resolved count rising by two.
2. **Given** a finding that was resolved and later reappears, **When** the next re-scan runs, **Then** it is flagged as regressed and re-opened.
3. **Given** a finding marked by the operator as a false positive or accepted, **When** re-scans run, **Then** it stays excluded and is never counted as open or as resolved-by-fix.

---

### User Story 3 - Lightweight, fast iteration (Priority: P3)

While actively fixing, the operator wants to re-scan repeatedly without friction. The re-scan is quick to launch and the updated report and remediation plan show only what is still open (plus any regressions), so the operator always sees the current state without wading through already-fixed items.

**Why this priority**: "Herramienta liviana" — the loop of fix → re-scan → see-what's-left must be fast and low-ceremony, or the operator won't use it mid-remediation.

**Independent Test**: During a remediation session, run the re-scan repeatedly and confirm each run is low-ceremony (one action, no new folder) and that the resulting plan lists only still-open findings and regressions.

**Acceptance Scenarios**:

1. **Given** a remediation session, **When** the operator re-scans after each fix, **Then** each run requires a single action and updates the same project.
2. **Given** several findings already resolved, **When** the operator opens the updated plan, **Then** it lists only still-open findings and regressions, not the resolved ones.

---

### Edge Cases

- **Regression**: a previously-resolved finding is detected again → it is re-opened and flagged as regressed, not silently treated as new.
- **Operator marks**: findings marked false-positive or accepted stay excluded across re-scans and are never counted as open or resolved-by-fix.
- **Different machine**: if the machine identity does not match the project's, the re-scan does not overwrite that project (it does not corrupt another machine's analysis).
- **No prior project**: if no project exists for the machine, the re-scan behaves like a first analysis and creates it.
- **Reduced coverage**: if a finding's status cannot be re-verified this run (e.g., the re-scan ran without the privileges the first one had), it is shown as unverified, never silently marked resolved.
- **Interruption**: if a re-scan is interrupted, the project is not left half-updated or unreadable; the prior state remains intact until the update completes.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: The system MUST let the operator re-analyze a machine and update that machine's existing analysis project in place, without creating a new per-run folder.
- **FR-002**: Each re-scan MUST classify every finding relative to the prior state as exactly one of: still-open, resolved (no longer detected), new (not seen before), or regressed (previously resolved, now detected again).
- **FR-003**: The system MUST preserve operator marks (false positive / accepted) across re-scans and MUST NOT count a marked finding as open or as resolved-by-fix.
- **FR-004**: The updated project MUST record a compact progress history of re-scans — each entry with a timestamp and the counts of open / resolved / new / regressed — so progress over time is visible.
- **FR-005**: After each re-scan, the remediation plan and report MUST reflect only the findings that are still open plus any regressions, so the operator always sees the current state.
- **FR-006**: A re-scan MUST only update a project whose machine identity matches; a mismatch MUST NOT overwrite the other machine's project.
- **FR-007**: If no project exists for the machine, the re-scan MUST create it (first-run behavior) rather than failing.
- **FR-008**: A finding whose status cannot be re-verified in a given run MUST be shown as unverified, never silently marked resolved.
- **FR-009**: The re-scan MUST preserve the project's prior content until the update completes successfully, so an interruption never leaves a half-written or unreadable project.
- **FR-010**: The re-analysis MUST uphold the same guarantees as the initial analysis: it performs no network connections and only reads the machine (per the project constitution).
- **FR-011**: For each finding, the operator MUST be able to see when it was first seen and, if applicable, when it was resolved or regressed.
- **FR-012**: The re-scan MUST be launchable as a single, low-ceremony action so it can be run repeatedly during a remediation session.

### Key Entities *(include if feature involves data)*

- **Analysis Project**: the living analysis for one machine, identified by that machine and kept in a stable location. It holds the latest findings with their current status, the operator marks, the per-finding history, and the progress history. The initial analysis establishes it; re-scans update it.
- **Finding Status & History**: for each finding, its current status (still-open / resolved / new / regressed / unverified) plus first-seen and resolved-or-regressed timestamps.
- **Progress Point**: one re-scan's summary — a timestamp and the counts of open / resolved / new / regressed — forming the project's progress history over time.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: 100% of re-scans update the existing project and create zero new per-run folders.
- **SC-002**: After the operator fixes a finding, a single re-scan shows that finding as resolved.
- **SC-003**: The operator can complete a fix → re-scan → see-what's-left cycle for a typical machine in under 3 minutes.
- **SC-004**: Across successive re-scans, the progress history's open and resolved counts match the operator's actual fixes with no drift (verified over at least 5 runs).
- **SC-005**: A finding that is fixed and later reappears is detected and flagged as regressed within one re-scan.
- **SC-006**: Findings marked false-positive or accepted remain excluded across 100% of re-scans.
- **SC-007**: An interrupted re-scan leaves the project readable and intact in 100% of interruptions (prior state preserved, no partial update surfaced).

## Assumptions

- **"Lightweight" means low-ceremony and in-place, not reduced coverage.** The re-scan keeps the same detector coverage and the same no-network / read-only guarantees as the initial analysis; "liviana" refers to running it as a single quick action that updates the same project (no new folder, fast diff and progress view), not to scanning less of the machine. A faster, targeted "re-check only the previously-found findings" mode is a possible future refinement, out of scope here.
- **A "project" is per machine.** It is identified by the machine's stable identity (as the existing analysis already does) and lives in a stable location so re-scans can find and update it.
- **"Resolved" = no longer detected** by the re-scan; **"regressed" = a previously-resolved finding detected again**.
- **Operator marks persist.** The existing false-positive / accepted marks carry over and govern what is excluded; this feature builds on them rather than replacing them.
- **Progress history is compact.** It stores run summaries (counts) and per-finding status transitions, not a full snapshot of every finding at every run, unless a later refinement asks for full snapshots.
- The initial, full analysis that creates the project is assumed to already exist (this feature is about re-scanning and updating it, not about the first scan).

## Dependencies

- Builds on the existing analysis and report generation, the operator marks (false positive / accepted), and the remediation / fix plan.

## Out of Scope

- Aggregating results across multiple machines (that is the existing fleet view).
- Automatically applying fixes (the existing Apply flow already covers that; this feature only re-analyzes and reports).
- Scheduling or unattended/background re-scans; the operator triggers each re-scan.
