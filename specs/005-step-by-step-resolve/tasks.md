---

description: "Task list for feature 005: resolución guiada paso a paso en la terminal"
---

# Tasks: Resolución guiada paso a paso en la terminal

**Input**: Design documents from `/specs/005-step-by-step-resolve/`

**Prerequisites**: plan.md, spec.md, research.md, data-model.md, contracts/cli-steps.md, quickstart.md

**Tests**: SÍ. Las pide el quickstart y la constitución las exige:

- VII: pruebas de inyección y por familia para todo lo que ejecuta;
- III, "Modo paso a paso": pruebas de "nunca se ejecuta un paso manual" y de "nada se escribe en
  la shell".

**Organization**: tareas agrupadas por historia de usuario. Cada historia se prueba por separado.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: se puede hacer en paralelo (archivos distintos, sin dependencias pendientes).
- **[Story]**: historia de usuario (US1…US4).

## Reglas fijas para todas las tareas

- **Importaciones**: solo `internal/cli/fix_apply.go` importa `internal/apply`
  (`tests/nonet/apply_imports_test.go`). No crear `internal/cli/fix_steps.go`.
- **Qué se ejecuta**: un paso `manual` o `info` NUNCA se ejecuta desde la herramienta. Solo los
  pasos `run` llaman a `Config.Exec.Run`, y solo con el `argv` que sale de `Session.steps(fx)`
  (acciones tipadas, S4/S5).
- **Confirmación**: Enter (línea vacía) nunca confirma ni elige nada; repite el prompt.
- **Idioma** (constitución 2.2.1): etiquetas, opciones, prompts y mensajes del flujo en inglés; título, riesgo y descripciones de los pasos (plantillas) en español.
- **Vista previa (S3)**: la lista exacta de pasos se muestra antes de la confirmación escrita del ID, en `--steps` y en la tecla `r`.
- **Lectura de la entrada**: sin lector permanente en segundo plano ni lectura adelantada. Nunca queda una lectura pendiente mientras corren la shell o un comando.
- **Escritura**: todo archivo se escribe con `outfs.Writer`, y el registro con `appendLog`.

---

## Phase 1: Setup

**Purpose**: confirmar que se parte de una base verde.

- [X] T001 Run the baseline from the repo root: `go test ./...` and `golangci-lint run`. Both must pass with 0 issues. Record any pre-existing failure in `specs/005-step-by-step-resolve/validation.md` (create it, header `# Validación 005`) before touching code.

---

## Phase 2: Foundational (Blocking Prerequisites)

**Purpose**: tipos, registro y helpers de Apply que usan todas las historias.

**⚠️ CRITICAL**: ninguna historia empieza antes de terminar esta fase.

- [X] T002 Extend the action log in `internal/apply/log.go`:
  - add `Mode string \`json:"mode,omitempty"\`` to `Attempt`; values `"apply"` or `"steps"`, and old lines without the field are read as `"apply"`;
  - add `Kind`, `Status`, `Description` and `Command` (all `string`, `omitempty`) to `StepResult`. `Kind` is `run`|`manual`|`info`; `Status` is `done`|`done_manually`|`skipped`|`failed`;
  - make `Apply` in `internal/apply/apply.go` set `Mode: "apply"`.
- [X] T003 Add the outcome constants `OutcomeCompleted = "completed"`, `OutcomeStopped = "stopped"` and `OutcomeInterrupted = "interrupted"` next to the existing ones in `internal/apply/apply.go`. Keep `applied`/`failed`/`cancelled`/`refused` unchanged.
- [X] T004 Refactor `internal/apply/apply.go` with no behavior change: extract the post-execution block of `Apply` (verification + rescan + `Resolved X of Y`) into `func (s *Session) finishFix(ctx context.Context, fx rs.Fix, before *inventory.Result, a *Attempt, out io.Writer) Result`. `Apply` calls it. Also extract the quarantine loop into `func (s *Session) runQuarantine(fx rs.Fix, a *Attempt, out io.Writer) error`, and the impact warnings of `Preview` into `func impactWarnings(fx rs.Fix) []string` (essential package, quarantine >10 files). `Preview` calls `impactWarnings`, which does not depend on Apply being enabled. Existing `internal/apply` tests and `tests/integration/apply_test.go` must still pass unchanged.
- [X] T005 Create `internal/apply/steps.go` with the data types from data-model.md:
  - `type StepKind string` (`KindRun="run"`, `KindManual="manual"`, `KindInfo="info"`);
  - `type StepStatus string` (`StatusPending="pending"`, `StatusDone="done"`, `StatusDoneManually="done_manually"`, `StatusSkipped="skipped"`, `StatusFailed="failed"`);
  - `type StepItem struct { Index int; Kind StepKind; Description, Why, Command string; Argv []string; Internal bool; Warning string; Status StepStatus; Previous string }`.

  Field rules, written as doc comments:
  - `index` "1..N";
  - `command` "el `argv` unido para `run`, el comando de la plantilla para `manual`, vacío para `info`. En el paso `run` de cuarentena: `move to quarantine: <ruta> …` (no es un comando de shell)";
  - `argv` "Solo en `run` de paquetes: el `argv` exacto, con el binario en ruta absoluta. Vacío en la cuarentena";
  - `internal` "`true` solo en la cuarentena: el paso se ejecuta en Go (`runQuarantine`) y su comando se muestra sin `$`";
  - `status` "`pending` → `done` | `done_manually` | `skipped` | `failed`".

  Also add `stepResultOf(it StepItem) StepResult`, which maps to the log fields from T002.
- [X] T006 [P] Create `internal/termio/lines.go`: a line reader shared by the step session and the `--wait` pause.
  - `type Lines struct`, `func New(r io.Reader) *Lines`, `func (l *Lines) ReadLine(ctx context.Context) (string, error)` and `func (l *Lines) Pending() bool`.
  - It reads byte by byte up to `\n`, with NO read-ahead: bytes after the current line stay unread for the operator's shell or a child process.
  - At most ONE read is in progress at any time, in a single-use goroutine. If `ctx` is cancelled, that read stays pending and the next `ReadLine` call receives its result instead of starting a second read. That way, after an interruption, a single Enter closes the "Resolver" terminal.
  - The package does not execute commands or write files.

  Tests in `internal/termio/lines_test.go`:
  - one line per call, and a `strings.Reader` keeps the remaining bytes;
  - cancel then call again → the same pending line, with no second read;
  - `Pending()` is true only while a read is in progress;
  - EOF → `io.EOF`.

**Checkpoint**: `go build ./...`, `go test ./internal/apply/... ./internal/termio/...` pass. The log is backward compatible.

---

## Phase 3: User Story 1 - Recorrer una solución paso a paso (Priority: P1) 🎯 MVP

**Goal**: `server-analytic fix <FIX-ID> --steps` recorre la solución paso a paso: "Step X of N", run / do it myself / skip / stop, y al final verificación, re-análisis, resumen y registro.

**Independent Test**: `go test ./internal/apply/ -run 'TestBuildSteps|TestStepSession'`. On a multi-step fix with the simulated executor, run step 1 (`r`+`y`), do step 2 manually (`m`, no-shell fallback, `y`) and skip step 3 (`s`). Then check that:
- every step showed `Step X of N`;
- only step 1 called the executor;
- the summary and the logged `Attempt` (`mode: steps`, `outcome: completed`) match each decision.

### Tests for User Story 1 ⚠️ (write first, must fail)

- [X] T007 [P] [US1] Write `TestBuildSteps` in `internal/apply/steps_test.go`. Use the real remediation templates (load them as the existing apply/remediation tests do) and a fake `LookPath`. Cover:
  - **(a)** applicable `upgrade` on debian: steps 1–2 are `run` (`/usr/bin/apt-get update`, then `/usr/bin/apt-get install -y --only-upgrade <pkg>`), and no guide step repeats them;
  - **(b)** `reinstall` on rhel with dnf: one `run` step;
  - **(c)** `quarantine`: one `run` step whose description is `Mover N archivo(s) a cuarentena (no se borran)`, with `Internal == true`, an empty `Argv` and a preview line with no `$` (`1. run     move to quarantine: <ruta>`). Guide steps with `mv `/`Move-Item` are dropped; `chmod 000` and `grep`/`lsof` stay `manual`; text-only guide steps are `info`;
  - **(d)** with `no-apply` present, or on a non-verified family (e.g. `darwin`), there are zero `run` steps:
    - for `upgrade`/`reinstall`, the typed-action commands appear as `manual` steps with the joined argv, and the equivalent guide steps are still hidden by fusion, so no command appears twice;
    - for `quarantine`, no typed-action step is generated and the guide's `mv`/`Move-Item` step is kept as `manual`;
  - **(d2)** when `s.steps(fx)` returns an error (invalid package or path, `ErrGuideOnly`): no typed-action step, every guide step kept, and the reason available for the header;
  - **(e)** a guide command containing shell metacharacters (`;`, `$(…)`, `|`) is always `manual` and never gets an `Argv`;
  - **(f)** indexes run 1..N with no gaps;
  - **(g)** with `no-apply` and an `openssl` upgrade, the degraded `manual` package step still carries the warning `is an essential system package` (computed with `impactWarnings`, not `Preview`).
- [X] T008 [P] [US1] Write `TestStepSession` (US1 cases) in `internal/apply/steps_test.go`. Use table-driven input from `termio.New(strings.NewReader(…))`, a recording fake `Executor` and a fake `Rescan`. Cases:
  - **preview before confirmation (S3)**: the `Steps (N):` overview, with every step's index, kind and command (or description for `info`), is printed BEFORE `Type <ID> to start`. Assert on output order. With `preConfirmed=true` the overview is still printed and the ID prompt is skipped;
  - wrong ID → `cancelled`, executor never called, exit code 3;
  - `r` then `y` → executor called once with the exact `Argv`;
  - `r` then `n` (or anything else) → not run, step prompt repeated;
  - empty line → prompt repeated and nothing chosen;
  - `s` → `skipped`;
  - `c` on an `info` step → advances;
  - `r` offered on a `manual` step → rejected, prompt repeated, executor never called;
  - `q` → `stopped` and `Stopped at step N. Nothing else was run.`; no verification and no rescan; exit code 3;
  - all steps done → verification + rescan, `Resolved X of Y findings.`, the `Summary:` line and exit 0 (all resolved) or 1 (pending);
  - the logged `Attempt` has `Mode=="steps"` and one `StepResult` per step with `Kind`/`Status` equal to the summary.

### Implementation for User Story 1

- [X] T009 [US1] Implement `func (s *Session) BuildSteps(fx rs.Fix, rep *rs.Finding) []StepItem` in `internal/apply/steps.go`, following research R2.
  - **Order**:
    1. `run` steps from `s.steps(fx)`, only when `s.Enabled(fx)` is true. Use Spanish descriptions per action: `Actualizar el índice de paquetes` (index update argv), `Actualizar <pkg> a la versión corregida` (upgrade), `Reinstalar <pkg> desde los repositorios` (reinstall), and one quarantine step `Mover N archivo(s) a cuarentena (no se borran)` with `Internal: true`, no `Argv`, and `Command: "move to quarantine: <p1>, <p2>…"` (the same words `Preview` uses).
    2. Guide steps from `rep.Remediation.Steps`: `manual` when `Command != nil`, otherwise `info`. `Why` comes from `Notes`.
  - **Fusion**: drop a guide step equivalent to a present `run` step.
    - `upgrade`/`reinstall`: the command contains the package name and a package-manager verb (`apt-get install`, `apt-get upgrade`, `apt install`, `dnf|yum upgrade|reinstall|update`, `zypper update|install`, `apk upgrade|fix|add`, `pacman -S`), or it is only an index update (`apt-get update`, `apt update`, `apk update`).
    - `quarantine`: the command contains `mv ` or `Move-Item`.
  - **When `Enabled` is false (R6)**:
    - `upgrade`/`reinstall`: emit the typed-action commands as `manual` steps (joined argv) instead of `run`, and still apply fusion against them, so the equivalent guide steps stay hidden;
    - `quarantine`: emit no typed-action step and do NOT fuse, so the guide's `mv`/`Move-Item` step remains as `manual`. The Go quarantine has no shell command to show.
  - **When `s.steps(fx)` returns an error** (validation or `ErrGuideOnly`): emit no typed-action step, keep every guide step and return the reason so `RunSteps` can show it in the header.
  - Also expose `func (s *Session) StepsPreview(fx rs.Fix, rep *rs.Finding) []string`, which returns one line per step from `BuildSteps`: `N. <kind>  $ <command>`, `N. run  <command>` with no `$` when `Internal`, or `N. info  <description>`. It is used by T010 and by the `fix` view (T030).
  - **Warnings**: attach `impactWarnings(fx)` to the action's step `Warning`, whether it is `run` or the degraded `manual` package step when Apply is disabled. Do not use `Preview`, which fails without Apply. For quarantine without Apply, attach the warning to the guide's remaining `mv`/`Move-Item` step.
  - **Comment**: state that fusion only HIDES guide steps and never turns guide text into an executable step.
- [X] T010 [US1] Implement the session dialog in `internal/apply/steps.go`: `type LineReader interface { ReadLine(ctx context.Context) (string, error) }`, `type StepIO struct { Lines LineReader; Out io.Writer }` and `func (s *Session) RunSteps(ctx context.Context, fx rs.Fix, rep *rs.Finding, preConfirmed bool, io StepIO) Result`.
  - **Input**: every answer is read with `io.Lines.ReadLine(ctx)` (a `*termio.Lines` in production, from T006): no read-ahead, and at most one read in progress. Bytes after the current line stay unread, so the operator's shell or a child process gets them. Language follows constitution 2.2.1: labels and prompts in English; title, risk and step descriptions in Spanish, as they come.
  - **Header** (contract): `Resolve <ID> · <title> · <N> findings`, `Risk: <risk>`, then either `Running steps from the tool: enabled (as <user>)` or `Running steps from the tool is disabled: <reason>. You can still do every step yourself.`.
  - **Preview (S3)**: print `Steps (N):` and the `StepsPreview` lines BEFORE any confirmation, whether `preConfirmed` is set or not.
  - **Start (S3)**: unless `preConfirmed`, ask `Type <ID> to start (anything else cancels): `. A mismatch gives `cancelled`, code 3, `Cancelled: nothing was run.`.
  - **Per step**: print `── Step X of N · <kind> ──…`, the description, `  $ <command>` when it is not empty (`  <command>`, with no `$`, when `Internal`), and `WARNING: <warning>` when it is set. Prompts per kind: run `[r] run  [m] do it myself  [s] skip  [q] stop > `; manual `[m] do it myself  [s] skip  [q] stop > `; info `[c] continue  [q] stop > `. Any other input, including an empty line, repeats the prompt.
  - **`r`**: ask `Run this step? type y to confirm: `. Only `y` runs `s.cfg.Exec.Run(ctx, Argv, out)`, or `s.runQuarantine` for the quarantine step; anything else returns to the step prompt. On success print `✓ Step X done`.
  - **`m`** (US1 fallback): print the command and ask `Did you complete this step? [y] yes  [n] no, back to the step  [s] skip > `. `y` → `done_manually` (`✓ Step X done manually`); `n` → step prompt; `s` → `skipped`.
  - **`s`**: `– Step X skipped`.
  - **`q`**: `stopped`, code 3, and print the summary. No verify, no rescan.
  - **End**: when every step is done or skipped, call `s.finishFix` (verification + `Re-scanning …` + `Resolved X of Y findings.`). For `upgrade`/`reinstall`, pass `before = s.cfg.Inventory` whether the package steps were run by the tool, done manually or skipped, so verification compares against the pre-session version. Then print `Summary: <n> run · <n> done manually · <n> skipped · <n> info` and `Logged to <path>`.
  - **Log**: always append exactly one `Attempt` with `Mode:"steps"` (via `appendLog`), using `stepResultOf` for each step that has been decided.
  - **Refusals**: refuse with code 10 when `s.cfg.IsTTY` is false (S1), or when the fix ID is not in the current report (the CLI checks the latter).
- [X] T011 [US1] Add the `--steps` bool flag to the `fix` command in `internal/cli/fix.go`.
  - Help text: `resolver la solución indicada paso a paso, en la terminal`.
  - It requires exactly one `FIX-ID` arg; otherwise return a `userMessage` with exit 10.
  - When it is set, skip the Bubble Tea view entirely: call the `run` function from `newApplier` with a request that carries `Mode: "steps"` and an empty `Confirm` (the session asks for the ID itself).
  - An unknown `FIX-ID` keeps the existing error (`no está en el último análisis`, exit 10).
  - Create ONE `lines := termio.New(os.Stdin)` in the `fix` command and pass it to `newApplier`, whose signature gains a `*termio.Lines` parameter. The `--wait` pause (`Press Enter to close`) uses `lines.ReadLine(context.Background())` instead of `bufio.NewReader(os.Stdin)`, so a read left pending by an interrupted session is consumed by the pause and one Enter is enough (L7).
- [X] T012 [US1] Add `Mode string` to `fixui.ApplyRequest` in `internal/ui/fixui/fixui.go`, documented as `"" o "apply" = aplicar entera; "steps" = sesión paso a paso`. Also add a `PreConfirmed bool` field. No key handling yet (that is US4).
- [X] T013 [US1] In `internal/cli/fix_apply.go`, `buildApplier` MUST return a non-nil applier and `run` even when Apply is disabled (`--no-apply`, `SA_NO_APPLY`, `no-apply` file, policy, no admin, non-verified family). The step session then runs with every step `manual` (FR-010); only the `Apply` path refuses. Add `StepsPreview(fx rs.Fix) []string` to the applier wrapper: it finds the representative finding and delegates to `Session.StepsPreview`. Make the `run(req)` closure dispatch on `req.Mode`: `"steps"` → find the representative finding (`fixplan.Representative(fx, fixplan.Covered(fx, byFP))`) and call `s.RunSteps(ctx, req.Fix, rep, req.PreConfirmed, apply.StepIO{Lines: lines, Out: os.Stdout})`, using the `*termio.Lines` received from `fix.go`; never create a second reader on `os.Stdin`, then return `Result.Code`. Otherwise use the current `Apply` path unchanged. Install a SIGINT/SIGTERM handler that cancels `ctx` (US3 relies on it).
- [X] T014 [US1] Make T007 and T008 pass: `go test ./internal/apply/ -run 'TestBuildSteps|TestStepSession'`. Then run `go test ./internal/... ./tests/nonet/...` to confirm the import rule still holds.

**Checkpoint**: `fix <ID> --steps` works end to end with simulated input. This is the MVP.

---

## Phase 4: User Story 2 - Hacer un paso a mano en mi propia shell (Priority: P1)

**Goal**: `m` abre la shell real del operador, sin argumentos ni entrada inyectada, con el comando a la vista y copiado por OSC 52. Al salir, pregunta si quedó hecho.

**Independent Test**: `go test ./internal/apply/ -run 'TestResolveShell|TestStepSessionShell'`. On a manual step the fake `ShellRunner` is called with no args and no stdin content written by the tool. After it returns, `y` records `done_manually`.

### Tests for User Story 2 ⚠️

- [X] T015 [P] [US2] Write `TestResolveShell` in `internal/apply/shell_test.go`, using a temp `/etc/shells` passed through a variable or parameter. Cases:
  - `$SHELL=/bin/bash`, listed and existing → `/bin/bash`;
  - `$SHELL` relative, missing or not listed → `/bin/sh`;
  - `$SHELL` empty → `/bin/sh`;
  - `$SHELL` with an argument (`/bin/bash -c x`) → `/bin/sh`;
  - Windows (`goos=="windows"`) → `%COMSPEC%`, or `cmd.exe` when it is empty;
  - `TestRealShellCommand`: `RealShell{Path:"/bin/sh"}.command(ctx)` returns an `*exec.Cmd` with `Args == []string{"/bin/sh"}` (no extra args) and `Stdin == os.Stdin`, `Stdout == os.Stdout`, `Stderr == os.Stderr` (inherited, never a pipe).
- [X] T016 [P] [US2] Write `TestStepSessionShell` in `internal/apply/steps_test.go`, using a fake `ShellRunner` that records its call. Check that:
  - `m` calls it exactly once with zero extra args;
  - nothing from the session input is forwarded to it: after the shell call, the session's input reader has consumed exactly the bytes of the lines answered so far, and nothing more;
  - the banner `── Your shell ── run the command below, then type \`exit\` to come back (runs as <user>):` and `  $ <command>` precede the call;
  - the copy callback received the command;
  - after the call, `y`→`done_manually`, `n`→step prompt again, `s`→`skipped`;
  - if the runner returns `ErrNoShell`, the fallback from T010 is used;
  - on a `run` step, `m` also opens the shell and never calls the executor.

### Implementation for User Story 2

- [X] T017 [US2] Create `internal/apply/shell.go`.
  - `func ResolveShell(getenv func(string) string, shellsFile string, goos string) string` implements R4: `$SHELL` only if it is absolute, has no spaces, exists and is listed in `/etc/shells`; otherwise `/bin/sh`; on Windows `%COMSPEC%`.
  - Interface `type ShellRunner interface { Run(ctx context.Context) error }` and `var ErrNoShell = errors.New("no interactive shell")`.
  - `RealShell{Path string}` has an unexported `command(ctx) *exec.Cmd`, which builds `exec.CommandContext(ctx, Path)` with NO args and `Stdin`/`Stdout`/`Stderr` set to `os.Stdin`/`os.Stdout`/`os.Stderr`. They are inherited, so nothing is written by the tool. `Run` executes `command(ctx)`, and returns `ErrNoShell` when the path does not exist or the process fails to start. The session already requires a TTY (S1).
  - Comment the constitution rule: III, "Modo paso a paso", no injection.
  - Add a justified `#nosec G204` (path comes only from `ResolveShell`).
- [X] T018 [US2] Add `Shell ShellRunner` and `Copy func(string)` to `apply.Config` in `internal/apply/apply.go`. Use them in `RunSteps`' `m` branch (`internal/apply/steps.go`):
  1. print the banner and the command;
  2. call `Copy(command)` when non-nil;
  3. call `Shell.Run(ctx)`;
  4. on `ErrNoShell`/nil Shell, fall back to the print-and-ask flow;
  5. then ask `Did you complete this step? …`.
- [X] T019 [US2] Wire the real shell in `internal/cli/fix_apply.go`: `Shell: apply.RealShell{Path: apply.ResolveShell(os.Getenv, "/etc/shells", runtime.GOOS)}`. For `Copy`, write the OSC 52 sequence to stdout, reusing the encoding fixui already uses. If fixui's helper is unexported, move it to a small exported func in `internal/ui/fixui` and call it from both.
- [X] T020 [US2] Make T015–T016 pass: `go test ./internal/apply/ -run 'TestResolveShell|TestStepSessionShell'`.

**Checkpoint**: US1 + US2 cover the core request. A manual step never leaves the tool and the tool never types into the shell.

---

## Phase 5: User Story 3 - Fallos durante la sesión (Priority: P2)

**Goal**: un paso `run` fallido detiene la sesión en ese paso y ofrece retry / do it myself / skip / stop. Una interrupción termina sin ejecutar nada más, y la sesión siguiente muestra lo hecho antes.

**Independent Test**: `go test ./internal/apply/ -run 'TestStepSessionFailure|TestStepSessionInterrupt|TestStepSessionPrevious'`.

### Tests for User Story 3 ⚠️

- [X] T021 [P] [US3] Write `TestStepSessionFailure` in `internal/apply/steps_test.go`, with a fake executor that returns exit 100 and then 0. Check:
  - `✗ Step 1 failed (exit 100)` and the output tail are printed;
  - the next prompt is `[r] retry  [m] do it myself  [s] skip  [q] stop > ` and the session does not advance by itself;
  - `r` asks `Run this step? type y to confirm:` again;
  - `y` → runs again, succeeds and advances;
  - `q` right after the failure → exit code 2 and a logged step with `Status:"failed"`;
  - `s` → `skipped` and the session continues.
- [X] T022 [P] [US3] Write `TestStepSessionInterrupt` in `internal/apply/steps_test.go`: cancel `ctx` while waiting for input or after step 1. Check that no further executor calls happen, `Outcome=="interrupted"`, the exit code is 130, and the log contains the steps decided so far. Add `TestNoPendingReadDuringChild`: both the fake `ShellRunner` and the fake `Executor` assert `lines.Pending() == false` while they run. This guards against stealing the operator's keystrokes (H1).
- [X] T023 [P] [US3] Write `TestStepSessionPrevious` in `internal/apply/steps_test.go`: pre-write an `actions.ndjson` with a `mode:"steps"` attempt for the same fix (step 2 `done_manually`, step 3 `skipped`), then start a new session. Check that the steps show `(previous session: done manually)` and `(previous session: skipped)`, that steps are matched by `Kind`+`Description`, and that `mode:"apply"` lines and other fix IDs are ignored.

### Implementation for User Story 3

- [X] T024 [US3] Implement the failure branch in `RunSteps` (`internal/apply/steps.go`). When `Exec.Run` gives `err != nil || code != 0`:
  - print `✗ Step X failed (exit N)` (or `: <err>`) and the last 20 lines of `tail`;
  - set the item to `failed`;
  - loop on `[r] retry  [m] do it myself  [s] skip  [q] stop > `. Retry re-asks the `y` confirmation. `q` after a failure ends with `Outcome: OutcomeStopped`, `Code: 2` and the message `Stopped at step N after a failure. Nothing else was run.`.

  Record each attempt's `ExitCode`, `OutputTail` and `DurationMS` in the step's `StepResult`; the last attempt wins.
- [X] T025 [US3] Implement interruption in `RunSteps`. Every prompt uses `Lines.ReadLine(ctx)`; the single-use goroutine and the pending-read handoff live in `termio` (T006). The shell and the executor only start after `ReadLine` has returned, so no read is pending while a child process owns the terminal. Check `ctx.Err()` before every executor call. On cancellation, print `Interrupted. Nothing else was run.`, log `Outcome: OutcomeInterrupted` and return `Code: 130`.
- [X] T026 [US3] Implement `func lastStepsAttempt(dataDir, fixID string) (*Attempt, error)` in `internal/apply/log.go`. It reads `actions.ndjson` line by line and returns the last `Mode=="steps"` attempt for `fixID`; a missing file → `nil, nil`; malformed lines are skipped. `RunSteps` fills `StepItem.Previous` by matching `Kind`+`Description` and prints `(previous session: <status with _ replaced by space>)` under the step.
- [X] T027 [US3] Make T021–T023 pass: `go test ./internal/apply/ -run 'TestStepSessionFailure|TestStepSessionInterrupt|TestStepSessionPrevious'`.

**Checkpoint**: failures and interruptions are recoverable and traceable.

---

## Phase 6: User Story 4 - Iniciar la sesión desde cualquier lado (Priority: P3)

**Goal**: la sesión se inicia desde el detalle de `fix` (tecla `r`, que también cubre el menú 3 y el botón "Resolver") y desde `run.sh fix <ID> --steps`.

**Independent Test**: `go test ./internal/ui/fixui/ -run TestResolveStepsKey` and `go test ./internal/cli/ -run TestFixStepsFlag`. Both reach a request with `Mode=="steps"` for the same fix ID.

### Tests for User Story 4 ⚠️

- [X] T028 [P] [US4] Write `TestResolveStepsKey` in `internal/ui/fixui/fixui_test.go`. In detail mode, `r` shows `Resolve <ID> step by step`, then the stub applier's `StepsPreview` lines under `Steps (N):` (S3: preview before confirmation), then `Type <ID> to start…`. Typing the exact ID rune by rune, then Enter, makes `Result(m)` return `&ApplyRequest{Fix: fx, Mode: "steps", PreConfirmed: true}`. A wrong ID makes it return `nil` and the view goes back to detail. Also check that `r` works on a guide-only fix (FR-001), unlike `a`, and that the detail help line equals `esc back · a apply · r resolve step by step · d done · s skip · c copy · q quit`.
- [X] T029 [P] [US4] Write `TestFixStepsFlag` in `internal/cli/fix_test.go`, with `newApplier` replaced by a stub that records the request. Check:
  - `fix FIX-XXXXXX --steps` → the stub gets `Mode=="steps"`, `PreConfirmed==false`, and the Bubble Tea program is not started;
  - `fix --steps` with no ID → exit 10;
  - an unknown ID → exit 10 with the existing message;
  - `--wait` + a session interrupted while waiting for an answer (the stub cancels while a `ReadLine` is pending) → the `Press Enter to close` pause ends with a single `\n` of input (L7).

### Implementation for User Story 4

- [X] T030 [US4] In `internal/ui/fixui/fixui.go`, add `StepsPreview(fx rs.Fix) []string` to the `Applier` interface, and add the `r` key in detail mode. It enters the existing confirm mode with a `stepsMode bool` flag on the model and the title `Resolve <ID> step by step`. Below the title it renders `Steps (N):` and the `StepsPreview` lines (S3: the exact list before the written confirmation). The prompt reuses `Type <ID> to start (anything else cancels):`. If `Options.Apply` is nil, `r` is not offered and the help line omits it; T013 guarantees it is non-nil in the full binary. On Enter with an exact match, set `m.request = &ApplyRequest{Fix: fx, Mode: "steps", PreConfirmed: true}` and `tea.Quit`. `r` is available for every fix, applicable or guide-only. Update the detail help line to the exact text from contracts/cli-steps.md.
- [X] T031 [US4] Verify the "Resolver" link path in `internal/desktop/session_linux.go`: `RunFix` opens `fix <ID> --wait`, which lands in detail, where `r` is available. No code change is expected. Add an assertion to `tests/integration/resolve_link_test.go` that the opened view's help line contains `r resolve step by step`.
- [X] T032 [P] [US4] Document the direct server command in `package/run.sh`: add the header comment line `#   sudo ./run.sh fix FIX-ID --steps   resolve one fix step by step`. `"$@"` is already passed through to `fix`, so check that no other change is needed. Add the same line, in English, to `package/README.txt` in the fix section.

**Checkpoint**: SC-005, the 3 entry points.

---

## Phase 7: Polish & Cross-Cutting Concerns

- [X] T033 Write the end-to-end test `TestStepByStep` in `tests/integration/steps_test.go` (build tag `integration`). Run it in the Debian 12 container used by `apply_test.go`, with EICAR seeded (`tests/integration/seed.sh`), and feed input through `script(1)` with `SHELL=/bin/sh`. Feed the answers with pauses, never all at once:
  - wait 7 s before the first one. `--steps` does not start the Bubble Tea view, but the Bubble Tea/termenv `init` still queries the terminal and reads input for up to 5 s per byte, and `script` never answers;
  - then pause 2 s between answers. Because the session never reads ahead (termio), the `exit` written for the shell stays in the terminal until the shell reads it, so no expect-style helper is needed;
  - the order follows `BuildSteps`: info → `c`, chmod → `m` + `exit` + `y`, quarantine (in place of the guide's `mv`) → `r` + `y`, grep/lsof → `s`.
  - **Case 1**: correct ID → `c` on info steps → `m` + `exit` + `y` on the `chmod` step → `r` + `y` on the quarantine step → `s` on `grep/lsof`. Expect `Resolved 1 of 1 findings`, the EICAR file in `<data-dir>/quarantine` and gone from its path, and the last `actions.ndjson` line with `mode:"steps"`, `outcome:"completed"` and the statuses `done_manually`, `done` and `skipped`.
  - **Case 2**: `q` at step 1 → `outcome:"stopped"`, exit 3, EICAR still present.
- [X] T034 Run the regression suites: `go test -tags integration ./tests/integration -run 'TestApply|TestResolveLink|TestReadOnly|TestSeededScan'`, then `go test ./...`. Apply, the link and the read-only scan must behave exactly as before. Record the results in `specs/005-step-by-step-resolve/validation.md`.
- [X] T035 [P] Update `docs/USO.md`: add a section "Resolver paso a paso" with the 3 entry points, the per-step options (`r`/`m`/`s`/`q`/`c`), the fact that guide commands are never run by the tool, the exit codes table from contracts/cli-steps.md, and an abbreviated sample screen.
- [X] T036 [P] Update `docs/ARQUITECTURA.md`: describe `Session.RunSteps` and `StepsPreview` (`internal/apply/steps.go`, preview before the ID, one-line-per-prompt input), `BuildSteps` fusion (hides only), `shell.go` (no injection), the `mode: steps` log fields, and the fact that `fix_apply.go` is still the only `cli` → `apply` bridge.
- [X] T037 Run `golangci-lint run` (0 issues; any new `#nosec` must carry a reason) and `go run ./internal/tools/outfscheck/cmd/outfscheck ./...`. Confirm that `internal/apply/shell.go` and `internal/termio` write no files.
- [X] T038 Run a constitution compliance pass against v2.2.1 and record each item with evidence (test name or file:line) in `specs/005-step-by-step-resolve/validation.md`:
  - III S1–S10, including S3: the step list is shown before the written ID in both entry paths (T008, T028);
  - Idioma (2.2.1): prompts and labels in English, template content in Spanish;
  - "Modo paso a paso": per-step `y`, Enter never confirms, guide text never executed (T007e, T008), no shell injection (T016), each step logged, failure waits (T021);
  - IV "Resolución guiada paso a paso";
  - I, no network.
- [X] T039 Regenerate the offline package with `make package`. Unzip it into the scratchpad and check that `run.sh` and `README.txt` contain the `--steps` line and that `run.sh fix <ID> --steps` starts the session on the test container.

---

## Dependencies & Execution Order

### Phase Dependencies

- **Setup (T001)** → **Foundational (T002–T006)** → user stories.
- **US1 (Phase 3)** depends only on Foundational. It is the MVP.
- **US2 (Phase 4)** depends on US1: it replaces the `m` fallback inside `RunSteps`.
- **US3 (Phase 5)** depends on US1: it adds the failure, interrupt and previous-session branches to `RunSteps`. It is independent of US2.
- **US4 (Phase 6)** depends on US1 (T012 `Mode`/`PreConfirmed`, T013 dispatch). It is independent of US2 and US3.
- **Polish (Phase 7)** runs after the desired stories. T033 needs US1 + US2 (it uses `m` with a real shell).

### Within each story

- Tests first; they must fail before implementation.
- `steps.go` tasks are sequential (same file): T009 → T010 → T018 → T024 → T025.
- The CLI tasks (T011, T013, T019) are sequential in their files.

### Parallel Opportunities

- T007 ∥ T008: same file but independent test funcs. Write them together, or split the file if editing concurrently.
- T015 (`shell_test.go`) ∥ T016.
- T021 ∥ T022 ∥ T023 (independent test funcs).
- T028 (`fixui_test.go`) ∥ T029 (`fix_test.go`) ∥ T032 (`run.sh`/README).
- T006 (`internal/termio`) can be written in parallel with T002–T005.
- After US1, US3 and US4 can proceed in parallel: US3 touches `internal/apply`, US4 touches `internal/ui/fixui` and `internal/cli/fix.go`.
- T035 ∥ T036 (docs).

## Parallel Example: User Story 4

```text
Task: "T028 TestResolveStepsKey in internal/ui/fixui/fixui_test.go"
Task: "T029 TestFixStepsFlag in internal/cli/fix_test.go"
Task: "T032 run.sh / README.txt --steps line"
```

## Implementation Strategy

### MVP First (User Story 1 only)

1. T001 baseline → T002–T006 foundational.
2. T007–T014: `fix <ID> --steps` with run / do it myself (print-and-ask) / skip / stop, verification, summary and log.
3. **Stop and validate**: `go test ./internal/apply/ -run 'TestBuildSteps|TestStepSession'`.

### Incremental Delivery

1. MVP (US1).
2. Add US2, the real shell. This completes the P1 request.
3. Add US3 (failures, interruption, previous session).
4. Add US4 (key `r` in `fix`, link, `run.sh`).
5. Polish: end-to-end test in the container, regressions, docs, lint, constitution evidence, `make package`.
