---
description: "Task list for 003-progress-fix-plan"
---

# Tasks: Barra de progreso y plan de soluciones

**Input**: Design documents from `/specs/003-progress-fix-plan/`

**Prerequisites**: plan.md, spec.md, research.md, data-model.md, contracts/, quickstart.md

**Tests**: obligatorios. La constitución v2.0.0 (III y VII) exige pruebas de inyección, de
aplicación por familia y de solo lectura del análisis, y el plan las define. Cada historia
escribe sus pruebas antes de implementar.

**Organization**: US1 (progreso, P1) y US2 (plan de soluciones, P1) son independientes. US3
(Apply, P2) y US4 (recapitulación, P3) dependen de US2.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: se puede hacer en paralelo (archivos distintos y sin dependencias pendientes).
- **[Story]**: US1-US4.
- Idioma:
  - la navegación de `fix`, el menú y los scripts del paquete van en inglés;
  - el contenido de las soluciones (títulos, riesgo y pasos), los reportes y los mensajes del
    binario van en español.

---

## Phase 1: Setup

- [X] T001 Crear los directorios `pkg/reportschema/fixplan/`, `internal/engine/progress/`, `internal/apply/`, `internal/ui/fixui/` y `testdata/fixplan/`, cada uno con un `doc.go` que describa su propósito. El de `internal/apply/doc.go` debe citar las 10 salvaguardas del Principio III v2.0.0
- [X] T002 [P] Verificar que `pkg/reportschema/go.mod` declara `go 1.20` y que no usa APIs posteriores a 1.20 (sin `slices`, `maps`, `min` ni `max` builtin), porque `fixplan` se compila también desde `legacy/`. Documentarlo en el comentario de `pkg/reportschema/fixplan/doc.go`

---

## Phase 2: Foundational (Blocking Prerequisites)

**Purpose**: tipos y esquemas compartidos por US1-US4.

- [X] T003 En `pkg/reportschema/types.go`, agregar los tipos `FixPlan`, `Fix`, `FixTarget`, `FixCounts`, `FixTotals` y `FixRecap` según `specs/003-progress-fix-plan/data-model.md`:
  - `id` debe cumplir `^FIX-[0-9A-F]{6}$`;
  - `action` es uno de `upgrade|reinstall|update_dependency|reinstall_dependency|quarantine|close_port|edit_config|upgrade_os|reboot|manual`;
  - `fingerprints` tiene al menos 1 elemento;
  - `guide_only_reason` es obligatorio si `applyable=false`.

  Agregar `FixPlan *FixPlan \`json:"fix_plan,omitempty"\`` a `Report` y cambiar `SchemaVersion` a `"1.1.0"`.
- [X] T004 [P] Actualizar `schemas/report.schema.json`: agregar `properties.fix_plan` y `$defs/fix`, con requeridos `id` (`^FIX-[0-9A-F]{6}$`), `action`, `title`, `severity`, `counts`, `fingerprints` (minItems 1), `applyable` y `fix_command`, y un `if/then` que exige `guide_only_reason` cuando `applyable=false`. `fix_command` puede estar vacío solo si `applyable=false` (binario legacy). Agregar un fixture válido `testdata/golden/report-fixplan.json` y verificar que `tests/schema` lo valida
- [X] T005 [P] Actualizar `schemas/live-events.schema.json`: el evento `progress` acepta los opcionales `percent` (integer 0-100), `eta_ms` (integer ≥ 0) y `current_domain` (string). Agregar los mismos campos (`omitempty`) a `Event` en `internal/engine/events/events.go`
- [X] T006 Ejecutar `go test ./pkg/... ./tests/schema/ ./internal/engine/...` y confirmar que los reportes 1.0.0 siguen validando, porque `fix_plan` es opcional

**Checkpoint**: los tipos y los esquemas compilan y validan. Las historias pueden empezar.

---

## Phase 3: User Story 1 - Ver cuánto falta del análisis (Priority: P1) 🎯 MVP

**Goal**: barra con porcentaje, tiempo transcurrido, ETA y área en curso en la TUI; porcentaje en
el texto plano; `percent` y `eta_ms` en el NDJSON; tiempo vivo por etapa en `make package`.

**Independent Test**: escenarios 1 y 2 de `specs/003-progress-fix-plan/quickstart.md`.

### Tests for User Story 1

- [X] T007 [P] [US1] Escribir `internal/engine/progress/estimator_test.go` con eventos sintéticos (reloj inyectable) que cubran:
  1. pesos por defecto sin historial (malware 40, filesystem 20, app_dependencies 10, os_packages 10, resto 4);
  2. pesos desde un `report.json` anterior (duración = `finished_at − started_at` por dominio);
  3. un dominio sin `items_total` usa el `items_inspected` anterior, o 0,5 mientras corre sin historial;
  4. el porcentaje es monótono aunque baje el cálculo bruto;
  5. 100 solo tras `scan_finished`;
  6. `eta_ms` ausente si p < 25 % o han pasado menos de 3 s;
  7. ETA suavizada con EMA α=0,3;
  8. `current_domain` = el dominio en curso con más peso pendiente.
- [X] T008 [P] [US1] Escribir pruebas de la barra en `internal/ui/live/tui_test.go`:
  - con 80 columnas la línea contiene `63%`, `transcurrido`, `restantes` y el área (mensajes del binario en español, constitución › Idioma);
  - con 30 columnas conserva al menos `63%`;
  - antes del 25 % muestra `estimating…`.

  En `internal/ui/live/plain_test.go`, verificar que la línea periódica contiene `progreso: 63%` y `restantes`, sin caracteres `█` ni `░`.

### Implementation for User Story 1

- [X] T009 [US1] Implementar `internal/engine/progress/estimator.go`:
  - `type Estimator struct` con `New(enabled []string, prev *rs.Report, now func() time.Time)`;
  - `Observe(e events.Event)`, que consume `domain_started`, `progress` (por dominio, `ItemsProgress`), `domain_finished` y `scan_finished`;
  - `Snapshot() (percent int, eta time.Duration, hasETA bool, current string)`, según research R1.

  Sin dependencias nuevas.
- [X] T010 [US1] En `internal/cli/scan.go`:
  - cargar el último `report.json` del historial del host (`report.History(dataDir)`), si existe;
  - crear el `Estimator` y suscribirlo de forma síncrona al bus antes del `Heartbeat`;
  - hacer que cada evento `Progress` publicado por `Bus.Heartbeat` lleve `Percent`, `EtaMs` y `CurrentDomain` del estimador. Agregar un hook `SetProgressDecorator(func(*events.Event))` en `internal/engine/events/bus.go`, que `Heartbeat` llama antes de publicar;
  - emitir un `Progress` final con `Percent=100` justo antes de `ScanFinished`.
- [X] T011 [US1] En `internal/ui/live/tui.go`, dibujar en la parte inferior la barra `[████░░░░] 63%  02:14 elapsed · ~1m20s left · <área>` con los campos del último evento `Progress`:
  - ancho adaptado a `tea.WindowSizeMsg`;
  - con menos de 40 columnas, solo `63% · ~1m20s`;
  - `estimating…` si no hay `eta_ms`.

  Las cadenas visibles en español (`transcurrido`, `restantes`, `estimando…`) van en `internal/i18n` con sus claves.
- [X] T012 [US1] En `internal/ui/live/plain.go` (y la clave `live.progress` de `internal/i18n`), cambiar la línea periódica a `progreso: N% · X/Y áreas · Z hallazgos · HH:MM:SS · ~Xm restantes`. Omitir la parte de restantes si no hay ETA. Actualizar `internal/i18n/i18n_test.go`
- [X] T013 [P] [US1] En `scripts/package.sh`, agregar un indicador de etapa que solo se activa si `[ -t 1 ]`:
  - `run_stage` lanza en segundo plano un bucle que cada segundo reescribe con `\r` la línea `[n/6] <Name> ..... running <dur>` y guarda su PID;
  - al terminar la etapa, o en `on_interrupt`, hace `kill` de ese PID y limpia la línea con `\r` y espacios antes de imprimir la línea final.

  Sin terminal no cambia nada: `tests/package/package_test.sh` debe seguir pasando sin modificaciones.
- [X] T014 [US1] Ejecutar `go test ./internal/engine/... ./internal/ui/... ./internal/i18n/` y `sh tests/package/package_test.sh`. Probar a mano `make analyze` en una terminal y verificar el porcentaje antes de 5 s y el ETA desde el 25 %

**Checkpoint**: US1 se puede entregar sola.

---

## Phase 4: User Story 2 - Plan de soluciones agrupadas (Priority: P1)

**Goal**: un `fix_plan` en `report.json`/HTML/MD, la vista interactiva `fix` (lista, detalle,
marcas `done`/`skip`, copiar), el menú `3) Fix problems on this machine` y `run.sh fix`.

**Independent Test**: escenarios 3, 4 y 5 de `specs/003-progress-fix-plan/quickstart.md`.

### Tests for User Story 2

- [X] T015 [P] [US2] Escribir `pkg/reportschema/fixplan/fixplan_test.go` (compatible con Go 1.20) con los casos:
  1. 40 hallazgos `os_packages` del mismo paquete con distintas `fixed_version` → 1 Fix `upgrade` con `to_version` = la mayor (comparación de versiones por segmentos numéricos; si son incomparables, la de la vulnerabilidad más grave) y `counts.total=40`;
  2. 100 hallazgos de malware cuyos paths están en `owners` → 1 Fix `reinstall` del paquete dueño. Si el paquete también tiene vulnerabilidades, se fusiona en el Fix `upgrade` (una sola solución);
  3. malware bajo `node_modules/foo/` → 1 Fix `reinstall_dependency` de `foo`;
  4. malware sin atribuir en el mismo directorio → 1 Fix `quarantine` con todos los paths;
  5. puertos → `close_port` por `proto:port`;
  6. hardening con evidencia de archivo → `edit_config` por ruta;
  7. todo hallazgo de severidad Media o superior pertenece a exactamente un Fix y ningún fingerprint se repite;
  8. `ID(key)` es estable y cumple `^FIX-[0-9A-F]{6}$`;
  9. orden: severidad ↓, score ↓, `counts.total` ↓, id ↑;
  10. 10 000 hallazgos se agrupan en menos de 1 s;
  11. la misma ruta escrita en el formato del inventario (`FileOwner`) y en el de la evidencia de malware da el mismo dueño, después de normalizar con `filepath.ToSlash(filepath.Clean(...))` y la misma raíz.
- [X] T016 [P] [US2] Crear el fixture `testdata/fixplan/findings-mixed.json` (los hallazgos de los casos 1-6 de T015) y `testdata/fixplan/owners.json`, usados por T015 y por T024
- [X] T017 [P] [US2] Escribir `internal/ui/fixui/fixui_test.go`, con mensajes simulados de Bubble Tea igual que `internal/ui/guide/guide_test.go`:
  - la lista muestra `Fix plan — N fixes cover M findings`;
  - cada fila tiene ID, severidad, título, `N findings` y `[apply]`/`guide only`;
  - `enter` abre el detalle con los pasos de la familia del host y la verificación;
  - `d` y `s` persisten en el `Saver` simulado;
  - `c` llama al `Clipboard` simulado con los comandos;
  - `f` filtra por severidad;
  - `q` sale;
  - con un análisis de `status != complete` se ve arriba `Scan incomplete (<status>): this plan may be partial.`;
  - el texto de navegación está en inglés.
- [X] T018 [P] [US2] Escribir `internal/report/fixplan_html_test.go`, que renderiza `report.html` con un `fix_plan` y verifica:
  - existe la sección "Plan de soluciones";
  - cada tarjeta tiene un `<button` con `data-fix-command="sudo ./run.sh fix FIX-…"`;
  - cada hallazgo cubierto tiene su botón **Fix**;
  - el HTML no contiene `http://`, `https://`, `localhost`, `fetch(`, `XMLHttpRequest` ni `<form` (Principio I);
  - la CSP sigue igual.

### Implementation for User Story 2

- [X] T019 [US2] Implementar `pkg/reportschema/fixplan/fixplan.go`:
  - `Build(findings []reportschema.Finding, owners map[string]string, osFamily, distroFamily string) []reportschema.Fix`, con las claves de research R4 (`pkg:`, `dep:`, `quarantine:<dir>`, `port:`, `config:`, `patch:`, `finding:`);
  - `ID(key string) string`: `FIX-` + 6 caracteres hexadecimales en mayúsculas de `sha256(key)`;
  - `Sort` y una función de comparación de versiones mínima, sin dependencias externas;
  - `applyable=false` por defecto, con `guide_only_reason`. US3 lo activa para las acciones implementadas;
  - detección de dependencias por ruta: `node_modules/<n>/`, `site-packages/<n>`, `dist-packages/<n>`, `vendor/<n>/`, `.m2/repository/…/<n>/<v>/` y `gems/<n>-<v>/`.
- [X] T020 [US2] Implementar en `pkg/reportschema/fixplan/fixplan.go` el título de cada Fix, en español:
  - `Actualizar <pkg> a <to_version>`;
  - `Reinstalar <pkg> (<n> alertas de malware)`;
  - `Poner en cuarentena <n> archivos en <dir>`;
  - `Cerrar el puerto <port>/<proto>`;
  - `Corregir <archivo>`;
  - `Actualizar <dep> en <location>`.

  `requires_admin` y `requires_reboot` salen de los hallazgos (kernel ⇒ reboot).
- [X] T021 [US2] En `internal/cli/scan.go`, al construir el reporte:
  - normalizar las claves de `inv.FileOwner` y las rutas de la evidencia de malware con `filepath.ToSlash(filepath.Clean(...))` y la misma raíz antes de pasarlas a `fixplan.Build`;
  - `report.FixPlan = &rs.FixPlan{Fixes: fixplan.Build(findings, inv.FileOwner, host.OSFamily, host.DistroFamily), Totals: …}`;
  - `fix_command` según la variable `SA_LAUNCHER`: `run.sh` → `sudo ./run.sh fix <ID>`, `run.bat` → `run.bat fix <ID>`; vacío → `sudo <ruta absoluta de os.Executable()> fix <ID> --output-dir <out> --data-dir <data>`. En Windows, sin `sudo`.
- [X] T022 [US2] En `internal/report/templates/report.html.tmpl` (y los helpers de `internal/report/html.go`), agregar la sección "Plan de soluciones" antes del detalle, según `contracts/report-and-events.md`:
  - tarjetas con insignia de severidad, "resuelve N hallazgos", pasos (de la remediación del primer hallazgo del grupo; en las soluciones `upgrade`, renderizados con `FixedVersion = fix.to_version`) y verificación;
  - `aplicable`/`solo guía`;
  - botón **Fix** con `data-fix-command` y el texto de ayuda;
  - un botón **Fix** en cada hallazgo cubierto (mapa fingerprint → fix);
  - JS inline con `navigator.clipboard.writeText` y, como alternativa, selección del `<code>`.
- [X] T023 [P] [US2] En `internal/report/templates/report.md.tmpl`, agregar la tabla "Plan de soluciones" con ID, acción, severidad, hallazgos y comando Fix
- [X] T024 [US2] Implementar `internal/ui/fixui/fixui.go`, el modelo Bubble Tea de lista y detalle según `contracts/cli-fix.md`:
  - interfaces inyectables `Saver` (state.json), `Clipboard` y `Applier`. `Applier` es nil en US2 y la tecla `a` muestra `Apply is not available in this build`;
  - estado por solución según la tabla FixState de `data-model.md`;
  - pasos renderizados con `internal/remediation` para la familia del host. En las soluciones `upgrade`, con `FixedVersion = fix.to_version` (FR-009).
- [X] T025 [US2] Implementar `internal/cli/fix.go` con el subcomando `fix [FIX-ID] [--list] [--no-apply]`:
  - carga el `report.json` más reciente de `--output-dir`;
  - si no hay: `No scan found. Run a scan first (make analyze / ./run.sh).`, código 10;
  - con un ID inexistente: el mensaje del contrato y código 10;
  - `--list` imprime texto plano sin TUI;
  - si el análisis no terminó (`status != complete`), `fix` y `fix --list` muestran arriba `Scan incomplete (<status>): this plan may be partial.`;
  - estado en `<data-dir>/fixes/state.json` escrito con `outfs` (0600);
  - registrar el subcomando en `internal/cli/root.go` y su ayuda en `internal/cli/help.go`.
- [X] T026 [P] [US2] Agregar `fix_plan` al reporte legacy en `legacy/cmd/server-analytic-legacy/main.go`:
  - `fixplan.Build(findings, nil, …)` en `report.json`, con `fix_command: ""`, `applyable=false` y `guide_only_reason: "legacy binary: guide only"` en todas las soluciones (constitución III: legacy sin Apply);
  - sección "Plan de soluciones" en `report.md`; en la columna del comando Fix dice `see steps`;
  - `make validate-legacy` debe seguir pasando (staticcheck y gosec incluidos).
- [X] T027 [US2] Menú y scripts:
  - en `scripts/menu.sh`, agregar `3) Fix problems on this machine` → `SA_FROM_MENU=1 $MAKE_CMD --no-print-directory fix` y cambiar el mensaje inválido a `Choose 1, 2, 3 or 0.`;
  - crear `scripts/fix.sh` (POSIX sh, usa `scripts/lib/common.sh`): compila si hace falta y ejecuta `bin/server-analytic fix --output-dir "$OUT_DIR"`, pasando un `FIX-ID` si viene en `$1`;
  - en el `Makefile`, agregar el objetivo `fix: ## Open the fix plan for this machine (apply fixes one at a time)`;
  - actualizar `tests/make/menu_test.sh`: 3 opciones, `fix` en `make help` y el nuevo mensaje inválido.
- [X] T028 [US2] En `package/run.sh` y `package/run.bat`:
  - exportar `SA_LAUNCHER=run.sh` / `run.bat`;
  - aceptar `fix [FIX-ID]` como primer argumento, que ejecuta `"$BIN" fix [ID] --output-dir "$OUT" --data-dir "$DATA"`;
  - si el script eligió el binario legacy, `run.sh fix` imprime `Fix plan is not available on this old system: see <reports>/<host>-<date>/report.md` y sale con 10. `run.bat` hace lo mismo en Windows 6.x;
  - tras un análisis con terminal, preguntar `Open the fix plan now? [y/N]` y abrir `fix` si la respuesta es `y`;
  - en `package/README.txt` (CRLF, inglés), agregar la sección `FIXING PROBLEMS` (`sudo ./run.sh fix`, el botón Fix del reporte y que Apply pide confirmación).
- [X] T029 [US2] Escribir la prueba de integración `TestFixPlanGrouping` en `tests/integration/fixplan_test.go`:
  - contenedor Debian 12 con un paquete desactualizado y 100 archivos con la firma de prueba EICAR dentro de un directorio de un paquete instalado;
  - verificar 1 Fix `upgrade` y 1 Fix `reinstall` (o fusionados en uno) y que `fixes ≤ 0,3 × findings`.

**Checkpoint**: US2 se puede entregar sola. El plan se ve y se navega, pero no aplica nada.

---

## Phase 5: User Story 3 - Aplicar la solución desde la herramienta (Priority: P2)

**Goal**: modo Apply por solución con las 10 salvaguardas (constitución III v2.0.0), verificación
y re-análisis de los dominios afectados.

**Independent Test**: escenario 6 de `specs/003-progress-fix-plan/quickstart.md`.

### Tests for User Story 3 (seguridad primero)

- [X] T030 [P] [US3] Escribir `internal/apply/validate_test.go` (salvaguarda 5):
  - **paquetes rechazados**: `foo;id`, `foo bar`, `$(id)`, `-oAPT::x`, `foo\nbar`, vacío, más de 128 caracteres y un nombre que no está en el inventario. Se acepta `libssl3:amd64` presente en el inventario;
  - **rutas rechazadas**: relativas, con NUL o `\n`, symlinks (`Lstat`), directorios, dentro de `<data-dir>` o `<output-dir>` y paths que no existen;
  - los binarios del gestor se resuelven a ruta absoluta.
- [X] T031 [P] [US3] Escribir `internal/apply/apply_test.go` con un `Executor` simulado:
  1. sin TTY → `refused` sin ejecutar nada (salvaguarda 1);
  2. confirmación distinta del ID exacto → `cancelled` sin ejecutar nada (S3);
  3. el paso 1 falla → el paso 2 no se ejecuta, `failed` (S6);
  4. éxito → verificación y re-análisis invocados y `applied` (S7);
  5. cada intento escribe exactamente una línea válida en `actions.ndjson`, con permisos 0600, y solo agrega (S8);
  6. `--no-apply`, `SA_NO_APPLY=1`, el archivo `no-apply` junto al ejecutable y el archivo de política del servidor (`/etc/server-analytic/no-apply`; `%ProgramData%\server-analytic\no-apply` en Windows; ruta inyectable en la prueba) → `refused` (S10);
  6b. una solución con `requires_admin` sin privilegios de administrador → `refused` con `Apply needs administrator rights: run with sudo / as Administrator`, antes de la vista previa y sin ejecutar nada;
  7. no existe una API para aplicar varias soluciones de una vez (S2): la firma de `Apply` recibe un solo `Fix`;
  8. el `argv` para cada familia coincide con la tabla de research R5;
  9. `quarantine` mueve el archivo a `<data-dir>/quarantine/<sha256>.bin` con 0400 y registra la ruta original y los permisos (S9).
- [X] T032 [P] [US3] Escribir `tests/nonet/apply_imports_test.go` → `TestScanDoesNotImportApply`: el grafo de imports del camino de `scan` (`internal/cli/scan.go` y sus dependencias excepto `fix.go`) no contiene `server-analytic/internal/apply`. Agregar la verificación inversa: `internal/apply` no importa `net/http`, `net/rpc` ni `crypto/tls`
- [X] T033 [P] [US3] Escribir `tests/integration/readonly_test.go` → `TestScanIsReadOnly` (SC-008):
  - en Debian 12, crear un marcador y correr un análisis completo;
  - `find / -xdev -newer /marker` excluyendo `/proc`, `/sys`, `/dev`, `/tmp/sa-out`, `/tmp/sa-data` y la carpeta del binario debe ser vacío.

### Implementation for User Story 3

- [X] T034 [US3] Implementar `internal/apply/validate.go`: `ValidatePackage(name string, inv *inventory.Result) error` (regex `^[A-Za-z0-9][A-Za-z0-9.+_:@~-]{0,127}$`, más presencia en el inventario) y `ValidateQuarantinePath(p string, toolDirs []string) error`, según research R5
- [X] T035 [US3] Implementar `internal/apply/actions.go`, las acciones tipadas `upgrade` y `reinstall` por familia:
  - debian: `apt-get update` y luego `apt-get install -y --only-upgrade|--reinstall`;
  - rhel, oracle, amazon y fedora: `dnf -y upgrade|reinstall`, con yum como alternativa;
  - suse: `zypper --non-interactive update|install -f`;
  - alpine: `apk upgrade|fix`;
  - arch: `pacman -S --noconfirm`;
  - darwin: `brew upgrade|reinstall`, con el usuario dueño de `brew --prefix` (nunca root);
  - windows: `winget upgrade --id <id> --silent --accept-source-agreements` (solo con id winget).

  Cada acción devuelve `[]Step{Argv}` con la ruta absoluta del binario, más una verificación de versión instalada con el inventario de solo lectura. Las demás acciones devuelven `ErrGuideOnly` con su motivo.
- [X] T036 [US3] Implementar `internal/apply/quarantine.go` en Go:
  - `Lstat` y archivo regular;
  - calcular el sha256;
  - `os.Rename` a `<data-dir>/quarantine/<sha>.bin`. Si es otro dispositivo, copiar, `fsync` y borrar el original solo si la copia verifica el hash;
  - `chmod 0400` y registro de la ruta y los permisos originales;
  - verificación: la ruta original ya no existe.
- [X] T037 [US3] Implementar `internal/apply/apply.go`:
  - `type Session` con `Executor` (real: `exec.CommandContext(abs, args...)`, entorno mínimo `PATH` fijo, `LANG=C`, `DEBIAN_FRONTEND=noninteractive`, timeout de 30 min por paso, salida en vivo al terminal y cola de 200 líneas para el registro);
  - `Preview(fix) []Step`;
  - `Apply(fix, confirmation string)` con la máquina de estados de `data-model.md` (requested → preview → running → verifying → rescan → applied/failed/cancelled/refused);
  - `Enabled() (bool, reason)` según `--no-apply`, `SA_NO_APPLY`, el archivo `no-apply` junto a `os.Executable()` y el archivo de política del servidor `/etc/server-analytic/no-apply` (Unix) o `%ProgramData%\server-analytic\no-apply` (Windows);
  - si la solución tiene `requires_admin` y el proceso no tiene privilegios de administrador, el intento queda `refused` con `Apply needs administrator rights: run with sudo / as Administrator`, antes de la vista previa;
  - detección de TTY con `golang.org/x/term`;
  - advertencia de impacto (`WARNING:`) para `quarantine` de más de 10 archivos o `reinstall` de libc, kernel, openssh, systemd o sudo.
- [X] T038 [US3] Implementar `internal/apply/log.go`: append a `<data-dir>/fixes/actions.ndjson` mediante `outfs.Writer.Append` (permisos 0600), con los campos de ApplyAttempt de `data-model.md`
- [X] T039 [US3] Agregar `internal/apply` a la lista `allowed` de `internal/tools/outfscheck/analyzer.go`, con el comentario `// Principio III v2.0.0: único paquete autorizado a modificar el sistema (modo Apply)`. Agregar un caso en `internal/tools/outfscheck/testdata` que verifique que otros paquetes siguen bloqueados
- [X] T040 [US3] Implementar el re-análisis en `internal/cli/fix.go`: tras `applied`, ejecutar el motor **en memoria** con `Enabled` = los `fix.Domains`, comparar con `fix.Fingerprints`, imprimir `Resolved N of M findings` y escribir `rescan {resolved, total, domains}` en `actions.ndjson`. **No** guardar este re-análisis en el historial ni escribir un `report.json`: un análisis parcial falsearía la recapitulación (US4) y los pesos del progreso (US1)
- [X] T041 [US3] Conectar Apply en `internal/ui/fixui/fixui.go`:
  - tecla `a` → vista previa con el `argv` exacto y el prompt `Type FIX-XXXXXX to confirm (anything else cancels):`;
  - ejecución con la salida en vivo;
  - resultado de la verificación y del re-análisis.

  En `pkg/reportschema/fixplan`/`internal/cli/scan.go`, marcar `applyable=true` solo para `upgrade`/`reinstall` en las familias con su prueba en verde (T042 para las 8 familias Linux; T043 en CI para macOS y Windows) y para `quarantine`. Si una prueba falla, esa familia sigue como guía. El resto sigue como `guide only` con su motivo. Códigos de salida de `fix FIX-ID` según `contracts/cli-fix.md`.
- [X] T042 [US3] Escribir la prueba de integración `TestApply` en `tests/integration/apply_test.go`. La terminal se simula con `script -qec "<cmd>" /dev/null` (util-linux) dentro del contenedor, sin dependencias nuevas. Contenedores con red solo para el gestor de paquetes: Debian 12, Rocky 9, Fedora 40, Oracle Linux 8, Alpine 3.20, openSUSE Leap 15, Arch y Amazon Linux 2023, cada uno con un paquete desactualizado. Casos:
  - sin TTY → `refused`;
  - ID incorrecto → `cancelled`;
  - ID correcto → `applied`, verificación OK, `Resolved N of N` y una línea en `actions.ndjson`;
  - archivo `no-apply` → deshabilitado;
  - cuarentena de un archivo EICAR.
- [X] T043 [US3] Agregar un job `apply` en `.github/workflows/ci.yml` que pruebe Apply en `macos-14` (`brew upgrade` de una fórmula de prueba desactualizada, como usuario no root) y en `windows-2022` (`winget upgrade --id` de un paquete de prueba). La terminal se simula con `script` en macOS y con ConPTY (`Start-Process` con `-NoNewWindow`) en Windows. Casos: confirmación correcta → `applied` y verificación OK; ID incorrecto → `cancelled`. El resultado decide si `applyable` se activa para `darwin` y `windows` (T041)

**Checkpoint**: Apply funciona con las 10 salvaguardas verificadas por pruebas.

---

## Phase 6: User Story 4 - Recapitular lo resuelto (Priority: P3)

**Goal**: el resumen por solución contra el análisis anterior: resuelta, pendiente, nueva y
"marked done but still detected".

**Independent Test**: escenario 8 de `specs/003-progress-fix-plan/quickstart.md`.

- [X] T044 [P] [US4] Escribir los casos de `Diff(prev, cur []Fix) FixRecap` en `pkg/reportschema/fixplan/diff_test.go`:
  - un ID presente antes y ausente ahora → `resolved` con su número de hallazgos;
  - presente en ambos → `pending`;
  - solo ahora → `new`.

  Agregar a `internal/ui/fixui/fixui_test.go` el caso "done + presente" → `marked done but still detected`.
- [X] T045 [US4] Implementar `Diff` en `pkg/reportschema/fixplan/diff.go`. En `internal/cli/scan.go`, llenar `fix_plan.previous_scan_id` y `fix_plan.recap` con el análisis anterior del historial
- [X] T046 [US4] En `internal/ui/fixui/fixui.go`, agregar el encabezado `Previous scan: N fixes resolved (M findings) · K new` y el estado `marked done but still detected`. En `report.html.tmpl`, agregar la línea de recapitulación sobre el plan

---

## Phase 7: Polish & Cross-Cutting Concerns

- [X] T047 [P] Actualizar `docs/USO.md` (en español):
  - la barra de progreso;
  - la opción 3 y `./run.sh fix`;
  - el botón Fix del HTML;
  - el modo Apply con sus salvaguardas, cómo desactivarlo (archivo `no-apply` en el zip, y el archivo de política del servidor `/etc/server-analytic/no-apply` o `%ProgramData%\server-analytic\no-apply`, que lo bloquea para cualquier copia de la herramienta) y dónde queda el registro.
- [X] T048 [P] Actualizar `docs/ARQUITECTURA.md`:
  - el flujo `fixplan` → `fixui` → `apply`;
  - la excepción de `outfscheck` para `internal/apply`;
  - la tabla de acciones aplicables por familia;
  - la garantía "el análisis no importa apply" y su prueba.
- [X] T049 Ejecutar `make lint LINT_STRICT=1`, `go test ./...`, `make validate-legacy` y `go test -tags integration ./tests/...`, y corregir lo que aparezca. golangci-lint (incluido gosec) debe quedar en 0 issues; los `#nosec` nuevos de `internal/apply` deben ir justificados
- [X] T050 Ejecutar los escenarios 1-9 de `specs/003-progress-fix-plan/quickstart.md` y registrar el resultado con evidencia en `specs/003-progress-fix-plan/validation.md`. Incluir la medición de SC-002: el error del ETA en dos análisis consecutivos de la estación
- [X] T051 Ejecutar `make package` y verificar:
  - el zip trae `run.sh fix`;
  - un `report.html` generado en un contenedor sin red tiene los botones Fix con `sudo ./run.sh fix FIX-…`;
  - `run.sh fix --list` funciona sin terminal.

---

## Dependencies & Execution Order

- **Setup (F1)** → **Foundational (F2)** → historias.
- **US1 (F3)**: depende solo de F2. Es independiente de US2-US4.
- **US2 (F4)**: depende de F2. US1 y US2 pueden ir en paralelo.
- **US3 (F5)**: depende de US2, porque usa `fixplan`, `fixui` y `fix.go`.
- **US4 (F6)**: depende de US2 (`fixplan`). Es independiente de US3.
- **Polish (F7)**: al final.

### Within each story

- **US1**: T007 y T008 → T009 → T010 → T011 y T012 en paralelo (archivos distintos) → T014. T013 es independiente (`package.sh`).
- **US2**: T015 y T016 → T019 → T020 → T021 → T022 → T024 → T025 → T027 → T028 → T029. T017 antes de T024, T018 antes de T022, T023 y T026 en paralelo tras T020.
- **US3**: T030, T031, T032 y T033 (pruebas) → T034 → T035 → T036 → T037 → T038 → T039 → T040 → T041 → T042 y T043 en paralelo (contenedores y CI).
- **US4**: T044 → T045 → T046.

### Parallel Opportunities

- F2: T004 y T005.
- US1 en paralelo con US2 (dos personas).
- Dentro de US2: T015, T016, T017 y T018; luego T023 y T026.
- Dentro de US3: las 4 pruebas T030-T033.
- US4 en paralelo con US3.
- Polish: T047 y T048.

## Parallel Example: User Story 2

```text
T015 pkg/reportschema/fixplan/fixplan_test.go
T016 testdata/fixplan/*.json
T017 internal/ui/fixui/fixui_test.go
T018 internal/report/fixplan_html_test.go
→ T019/T020 fixplan.go → T021 scan.go → T022 html | T023 md | T026 legacy
```

## Parallel Example: User Story 3

```text
T030 validate_test.go · T031 apply_test.go · T032 apply_imports_test.go · T033 readonly_test.go
→ T034 validate.go → T035 actions.go → T036 quarantine.go → T037 apply.go → T038 log.go
```

## Implementation Strategy

### MVP

1. F1 + F2.
2. US1: barra de progreso, el pedido más visible y de menor riesgo.
3. US2: plan de soluciones, el corazón del pedido. Con esto ya se ve qué hacer y en qué orden,
   con el botón Fix copiando el comando.

### Incremental

4. US3: Apply con salvaguardas. Se habilita por familia a medida que pasa `TestApply`.
5. US4: recapitulación.
6. Polish: documentación, validación completa y paquete.
