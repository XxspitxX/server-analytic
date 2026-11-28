# Implementation Plan: Barra de progreso y plan de soluciones

**Branch**: `003-progress-fix-plan` | **Date**: 2026-11-20 | **Spec**: [spec.md](spec.md)

**Input**: Feature specification from `/specs/003-progress-fix-plan/spec.md`

## Summary

Tres piezas sobre el escáner existente:

1. **Progreso**: un estimador que pondera cada área por lo que tardó en el análisis anterior del
   mismo host. Alimenta una barra con porcentaje, tiempo transcurrido, tiempo restante y área en
   curso en la TUI, el porcentaje en el modo texto y los campos `percent` y `eta_ms` en los
   eventos. La opción 1 del menú muestra el tiempo vivo de la etapa en curso.
2. **Plan de soluciones**: un agrupador compartido con legacy (`pkg/reportschema/fixplan`) que
   convierte hallazgos en soluciones con ID estable (`FIX-XXXXXX`):
   - por paquete o dependencia, con la versión mínima que corrige todo;
   - malware atribuido a su paquete o dependencia;
   - por puerto y por archivo de configuración.

   Va en `report.json` 1.1.0, en el HTML (con un botón **Fix** que solo copia el comando) y en
   un subcomando interactivo `fix`, con marcas `done`/`skip` y recapitulación contra el análisis
   anterior.
3. **Apply**: `internal/apply`, un conjunto cerrado de acciones tipadas:
   - upgrade y reinstall con el gestor de paquetes de cada familia, en `argv` y sin shell;
   - cuarentena de archivos implementada en Go.

   Cumple las 10 salvaguardas de la constitución 2.0.0: TTY, una solución a la vez,
   confirmación escribiendo el ID, validación contra el inventario, alto ante el primer error,
   verificación, re-análisis de los dominios afectados, registro, cuarentena y desactivable.

## Technical Context

**Language/Version**: Go 1.27 (main); Go 1.20 para `pkg/reportschema/fixplan`, porque lo usa
legacy; POSIX sh y batch para los scripts.

**Primary Dependencies**:
- las existentes: Bubble Tea/Lip Gloss (TUI), cobra, `golang.org/x/term`;
- ninguna dependencia nueva.

**Storage**:
- `report.json` con `fix_plan`;
- `<data-dir>/fixes/state.json` (marcas) y `<data-dir>/fixes/actions.ndjson` (registro, solo se
  agregan líneas);
- `<data-dir>/quarantine/`.

Todo con `outfs`, permisos 0600/0700.

**Testing**:
- unitarias: agrupación, orden, ID estable, diff, estimador con eventos sintéticos, validación
  de Apply contra inyección y executor simulado;
- integración en contenedores: agrupación real, Apply por familia, análisis de solo lectura;
- grafo de imports (el análisis no alcanza `apply`).

**Target Platform**: las 10 plataformas main (Linux de todas las familias, Windows, macOS). Apply
se habilita **por familia solo si su prueba de aplicación pasa** (constitución VII):

- 8 familias Linux en contenedores (T042: Debian, Rocky, Fedora, Oracle, Alpine, openSUSE, Arch y
  Amazon);
- macOS (brew) y Windows (winget) en CI (T043).

Si una prueba no pasa, esa familia queda como guía. Legacy: solo el plan en el reporte, sin
comando Fix.

**Project Type**: CLI/TUI existente (single project).

**Performance Goals**:
- el porcentaje aparece en menos de 5 s;
- el ETA tiene ±30 % de error en el 80 % de las mediciones a partir del segundo análisis;
- construir el plan con 10 000 hallazgos lleva menos de 1 s.

**Constraints**:
- el análisis sigue siendo de solo lectura;
- el HTML es estático;
- ninguna conexión propia de la herramienta;
- Apply sin `--yes` ni modo en bloque.

**Scale/Scope**:
- 1 paquete compartido nuevo (`fixplan`), 2 paquetes internos (`engine/progress`, `apply`) y 1
  subcomando (`fix`);
- cambios en la TUI y en el texto plano, el reporte HTML/MD/JSON, el esquema 1.1.0, el menú,
  `run.sh`/`run.bat`, `package.sh` y `outfscheck`.

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-check after Phase 1 design.* (Constitución v2.0.0)

| Principio | Cumple | Cómo |
|-----------|--------|------|
| I. Cero red | ✅ | Sin conexiones propias. El HTML es estático y su botón solo copia (I, viñeta nueva). Apply invoca al gestor del SO, que es una acción del operador según I. `verify-nonet` y strace siguen sobre el análisis |
| II. Binario único | ✅ | Todo en el mismo binario por plataforma. El agrupador es compatible con Go 1.20 para legacy |
| III. Solo lectura por defecto; corrección con consentimiento | ✅ | **S1** TTY obligatoria y sin `--yes` (R6). **S2** sin "aplicar todas" (contrato `fix`). **S3** vista previa del `argv` y confirmación escribiendo el ID. **S4** acciones tipadas en Go, nunca los `command:` de las plantillas, el reporte ni la base (R5). **S5** paquete validado contra el inventario y una regex, rutas limpias sin symlinks, `exec` sin shell. **S6** alto ante el primer error. **S7** verificación y re-análisis de los dominios afectados (R7). **S8** `actions.ndjson` 0600, solo agregar. **S9** malware a cuarentena, sin borrar, con advertencia de impacto. **S10** `--no-apply`, `SA_NO_APPLY` y archivo `no-apply`. Legacy sin Apply. El análisis no enlaza `apply` (prueba de imports) y hay prueba de solo lectura en contenedor |
| IV. Remediación accionable y plan de soluciones | ✅ | Agrupación por acción, versión mínima que corrige todo (FR-009) y nada de severidad Media o superior fuera del plan (invariante y prueba) |
| V. Análisis exhaustivo | ✅ | Sin cambios en los detectores |
| VI. Reportes consolidables | ✅ | Esquema 1.1.0 aditivo; `fleet` acepta 1.x |
| VII. Seguridad de la herramienta | ✅ | Las acciones de Apply son código de seguridad: pruebas de inyección y pruebas de aplicación y verificación en contenedor por familia antes de marcar `applyable`. Sin pruebas, la acción es solo guía. Sin dependencias nuevas. `outfscheck` amplía la excepción de forma explícita para `internal/apply` |
| VIII. Menú make | ✅ | Menú numerado con `3) Fix problems on this machine`; los objetivos individuales siguen; el modo guiado sigue |
| Idioma | ✅ | Menú y navegación de `fix` en inglés (menú/paquete); contenido de soluciones, reportes y mensajes del binario en español |

**Resultado**: pasa sin violaciones.

**Re-check post-diseño**: pasa. Dos puntos vigilados:

1. **`outfscheck` y `internal/apply`**: la excepción se limita a un paquete y la prueba de
   imports garantiza que el análisis no lo usa.
2. **Apply para macOS y Windows**: brew y winget por id. Los KB quedan como guía. Se marcan
   `applyable` solo si pasa el job de CI (`macos-14`, `windows-2022`, T043).
3. **Re-análisis tras Apply**: es en memoria y no se guarda en el historial, para no falsear la
   recapitulación ni los pesos del progreso (research R7).

## Project Structure

### Documentation (this feature)

```text
specs/003-progress-fix-plan/
├── plan.md
├── research.md
├── data-model.md
├── quickstart.md
├── contracts/
│   ├── cli-fix.md
│   └── report-and-events.md
├── checklists/requirements.md
└── tasks.md            # /speckit-tasks
```

### Source Code (repository root)

```text
pkg/reportschema/
├── types.go                     # FixPlan/Fix en Report (omitempty); SchemaVersion 1.1.0
└── fixplan/                     # NUEVO (Go 1.20): Build, ID, Sort, Diff; claves R4
internal/engine/progress/        # NUEVO: Estimator (pesos del historial, ETA suavizada, monotonía)
internal/engine/events/          # Progress con percent/eta_ms/current_domain
internal/ui/live/                # barra en la TUI; porcentaje en el texto plano
internal/apply/                  # NUEVO: acciones tipadas, validación, executor, cuarentena, registro
internal/ui/fixui/               # NUEVO: TUI de lista, detalle y Apply (Bubble Tea)
internal/cli/fix.go              # NUEVO: subcomando fix (lista, ID, --list, --no-apply)
internal/cli/scan.go             # construye fix_plan con FileOwner; pesos del historial
internal/report/                 # sección y botón Fix en HTML; tabla en MD; fix_command según SA_LAUNCHER
internal/tools/outfscheck/       # excepción explícita para internal/apply
schemas/report.schema.json       # 1.1.0: fix_plan, $defs/fix
schemas/live-events.schema.json  # progress: percent, eta_ms, current_domain
legacy/cmd/server-analytic-legacy/main.go   # fix_plan (sin owners) en report.json/md
scripts/menu.sh, scripts/fix.sh (NUEVO), scripts/package.sh   # opción 3; indicador de etapa
package/run.sh, package/run.bat, package/README.txt          # subcomando fix y pregunta al final
Makefile                         # objetivo fix
tests/integration/               # TestFixPlanGrouping, TestApply (por familia), TestScanIsReadOnly
tests/nonet/                     # TestScanDoesNotImportApply
testdata/fixplan/                # fixtures de agrupación
docs/USO.md, docs/ARQUITECTURA.md
```

**Structure Decision**: se mantiene el single project.

- El agrupador va en el módulo compartido `pkg/reportschema` para que legacy lo use sin
  duplicar.
- Apply va en un paquete interno aislado, el único con permiso para ejecutar comandos que
  modifican el sistema. Así la revisión de la constitución puede auditar un solo lugar.

## Complexity Tracking

Sin violaciones de la constitución. La excepción de `outfscheck` para `internal/apply` no es una
violación: es la implementación que exige el Principio III v2.0.0. Queda documentada en
`docs/ARQUITECTURA.md`.
