# Implementation Plan: Reporte usable y remediación más detallada

**Branch**: `010-report-ux-remediation` · **Spec**: [spec.md](./spec.md) · **Date**: 2026-11-25

## Summary

Mejorar la experiencia del reporte HTML y la remediación, sin tocar la detección ni el esquema. Cuatro
frentes: (US1) que "Resolver" funcione de verdad en Linux y nunca falle en silencio — feedback claro y
copia-comando siempre como respaldo; (US2) tablas y lista de hallazgos **paginadas, con buscar/filtrar/
ordenar** y navegación rápida, sin scroll interminable; (US3) **detalle por incidente** con comandos
específicos para el sistema detectado y verificación, marcando explícitamente cuándo solo hay guía
genérica; (US4) hallazgos de malware **agrupados por confianza** (confirmado vs heurístico/baja
confianza), etiquetados y sin tono alarmista, con marcado de falso positivo accesible. Todo vive en la
generación del reporte (`internal/report` + plantillas + JS/CSS embebidos) y en la integración de
escritorio de Linux (`internal/desktop`). El reporte sigue siendo estático, autocontenido y sin red; el
análisis sigue siendo de solo lectura. **No hay cambio de esquema** (confianza, verificación,
`remediation.generic` y `host_id` ya existen en 1.5.0).

## Technical Context

- **Language/Version**: Go (binario único — Principio II). El reporte usa `html/template` con CSS y
  JavaScript **embebidos** (`internal/report/html.go`, `internal/report/templates/report.html.tmpl`).
  Sin librerías de frontend, sin CDN, sin red (Principio I).
- **Building blocks (reused)**:
  - `internal/report/html.go` + `templates/report.html.tmpl` — hoy ya tienen `<details>` expandibles,
    un filtro de plan (`#fsev/#fdom/#fq/#fmark`), la ficha de malware con `confLabel`, y el botón
    "Resolver" con copia + enlace + respaldo (`fixhint/fixreg/fixoff`, `localStorage sa-open-terminal`).
  - `internal/report/html.go:fixLink` — `server-analytic://fix/<ID>?host=<host_id>` (solo reportes main
    de Linux).
  - `internal/desktop/` — `register_linux.go` (crea `.desktop` + `mimeapps.list`), `open.go`,
    `terminal_linux.go`, `session_linux.go`; el registro es `./run.sh fix --register-link`.
  - `pkg/reportschema` `MalwareIntel.Confidence` (`exact|signature|heuristic`), `FalsePositive`,
    `Matches[].Engine`; `Finding.Remediation` (`Steps`, `Generic`), `Finding.Verification`.
  - `internal/marks` + consola (spec 008) — marcar falso positivo.
- **Storage**: ninguno nuevo. El reporte es un archivo estático. El estado de las tablas (página,
  filtro, orden) es de lado del cliente, efímero (sin persistencia salvo las preferencias ya existentes
  en `localStorage`).
- **Schema**: **sin cambios** — `SchemaVersion` se mantiene en 1.5.0. Todo lo que se necesita ya está en
  el modelo del hallazgo. Si se requiere un dato derivado para presentación, se calcula en la vista
  (`report.BuildView`), no en el esquema.
- **Testing**: pruebas Go del render (golden/HTML), de la integración de escritorio de Linux y del
  escape de datos del sistema analizado (Principio VII). Las puertas `tests/nonet` y `outfscheck` se
  mantienen verdes. El reporte DEBE seguir siendo legible sin JavaScript (SC-006).
- **Target platform**: el reporte se abre en cualquier visor; la integración "Resolver" apunta a Linux
  con escritorio (el objetivo de la feature), sin empeorar otros sistemas.
- **Project type**: herramienta CLI de un solo proyecto (Opción 1); el reporte HTML es su interfaz.
- **Performance goals**: tablas utilizables y respuesta < 1 s a buscar/filtrar/ordenar con miles de
  hallazgos (SC-002); llegar a cualquier acción en ≤ 2 interacciones (SC-001).
- **Constraints**: HTML estático y autocontenido, sin recursos externos ni red (Principio I); análisis de
  solo lectura (Principio III); "Resolver" abre la guía, nunca aplica (Principio III); datos del sistema
  analizado siempre escapados en la página (Principio VII); español (Restricciones › Idioma).
- **Scale/scope**: miles de hallazgos por equipo (el reporte real tenía ~7 500); la paginación y los
  filtros deben mantener el DOM manejable a esa escala.

## Constitution Check

| Principio | Puerta | Estado |
|---|---|---|
| I — 100 % local, cero remoto (NO NEGOCIABLE) | Reporte estático, autocontenido, sin recursos externos ni red; JS/CSS embebidos | **PASS** — la paginación/filtros/detalle son de lado del cliente embebidos; "Resolver" abre el enlace propio ya permitido |
| III — Solo lectura (NO NEGOCIABLE) | El reporte no modifica el sistema; "Resolver" abre la guía, nunca aplica; marcar FP usa las marcas del operador existentes | **PASS** |
| II — Binario único Go | Sin binario nuevo, sin dependencias nuevas | **PASS** |
| IV — Remediación accionable | Comandos específicos por sistema + verificación; agrupar malware por confianza respeta las marcas | **PASS** — es justo lo que IV exige |
| VI — Reportes estructurados offline | Sin cambio de esquema; el JSON sigue consolidable | **PASS** — esquema 1.5.0 intacto |
| VII — Seguridad de la propia herramienta | Datos del sistema analizado escapados en la página; el JS nuevo no abre XSS; pruebas de escape | **PASS** — con prueba de escape obligatoria para los elementos interactivos nuevos |
| Idioma (Restricciones) | Reporte y mensajes en español | **PASS** |

No hay violaciones. No se requieren entradas en Complexity Tracking. **Sin cambio de esquema** (no
aplica el bump MAJOR de esquema).

## Project Structure

### Documentation (this feature)

```
specs/010-report-ux-remediation/
├── spec.md          # done
├── plan.md          # this file
├── research.md      # Phase 0
├── data-model.md    # Phase 1
├── quickstart.md    # Phase 1
└── contracts/
    ├── report-ui.md        # paginación/filtros/orden/detalle + respaldo sin JS
    └── resolve-action.md   # resultados de "Resolver" (abre guía / copia / otro equipo)
```

### Source Code (repository root) — áreas tocadas

```
internal/report/html.go                      # CSS embebido; modelo de vista: agrupar malware por
                                             #   confianza; flag "solo guía genérica" para mostrar
internal/report/templates/report.html.tmpl   # paginación, buscar/filtrar/ordenar, índice/nav rápida,
                                             #   detalle por incidente, sección malware por confianza,
                                             #   JS embebido; respaldo legible sin JS
internal/report/html.go / view               # BuildView: señales de presentación (confianza, genérico)
internal/desktop/register_linux.go           # registro robusto del enlace; diagnóstico
internal/desktop/open.go, terminal_linux.go  # "Resolver": abrir terminal con feedback claro
internal/report/resolve_button_test.go       # feedback/respaldo de "Resolver"
internal/report/*_test.go, testdata/golden/  # golden HTML: paginación, grupos de malware, sin-JS
tests/nonet, tests/integration               # puertas + flujo "Resolver" en Linux (contenedor)
```

## Complexity Tracking

Ninguna. La feature es de presentación y de arreglo de la integración de escritorio; no agrega
dependencias, procesos ni excepciones constitucionales, y no cambia el esquema ni la detección.
