# Implementation Plan: Reducción de falsos positivos y ruido

**Branch**: `013-trusted-baseline-fp` | **Date**: 2026-11-26 | **Spec**: [spec.md](./spec.md)

**Input**: Feature specification from `specs/013-trusted-baseline-fp/spec.md`

## Summary

Reducir el ruido del reporte (falsos positivos y repeticiones) de forma determinista y offline, con 6 palancas: (1) **baseline de confianza** de componentes del SO curado en el build y verificado offline por firma; (2) **consolidación** de una misma vulnerabilidad por paquete+versión; (3) **exclusiones** de directorios de desarrollo/herramientas/propios en detectores propensos a FP; (4) **incremental por defecto**; (5) **auto-exclusión** del propio binario/dependencias; (6) **build al día** (Go/deps) para no generar alertas. La inteligencia (incluida IA) vive solo en el build; el escáner consume datos versionados sin IA (Principios I/II).

## Technical Context

**Language/Version**: Go 1.27 (toolchain go1.27.4), `CGO_ENABLED=0`, binario único.

**Primary Dependencies**: ninguna nueva en el escáner. Reusa `internal/inspect` (verificación de firma Authenticode ya existente: `SystemSignature` con WinVerifyTrust, offline), `internal/detectors/malware/scope.go` (walk/exclusiones), `internal/report/aggregate.go` + `reconcile.go` (agregación/incremental), `pkg/reportschema`. Enriquecimiento del baseline en `dbbuilder/` (donde ya hay internet y se permite IA/herramientas).

**Storage**: datos versionados embebidos/empaquetados (baseline de confianza + lista de exclusión) que viajan con la base `.sadb` o embebidos en el binario firmado; se consumen de solo lectura offline. Proyecto incremental por equipo en `server-analytic-out/<host>/` (spec 009).

**Testing**: `go test ./...` (unitarios + golden), `tests/schema` (esquema aditivo), `tests/integration` (contenedores por distro), `tests/nonet` (cero red / sin IA). Fixtures etiquetadas para medir FP/dedup (SC-007/008).

**Target Platform**: Linux, Windows (Authenticode), macOS; el escáner offline en los 200 servidores.

**Project Type**: CLI / herramienta de un solo binario (single project).

**Performance Goals**: la consolidación debe reducir el conteo de hallazgos del reporte Linux de prueba de ~5361 a un orden de magnitud menor sin perder cobertura real; las exclusiones no deben aumentar el tiempo de análisis.

**Constraints**: 100% offline y sin IA en el equipo analizado; solo lectura; determinista y reproducible; esquema aditivo (sin romper 1.7.0).

**Scale/Scope**: 200 servidores heterogéneos; reportes de miles de hallazgos hoy.

## Constitution Check

| Principio | Gate | Cumple |
|-----------|------|--------|
| I — 100% local, sin red en el análisis | Las exclusiones, el baseline y la verificación de firma se resuelven con datos locales/embebidos; la verificación Authenticode usa WinVerifyTrust local (sin red). La curación con IA ocurre solo en el build. | ✅ (gate `tests/nonet`) |
| II — binario único, sin IA en el núcleo | Ninguna dependencia nueva de red/IA en el escáner. La IA del build produce datos verificados; el escáner solo los lee. Firma Windows aislada con build tags (`signature_windows.go`/`signature_other.go` ya existen). | ✅ (gate `TestNoAIInAnalysis`) |
| III — solo lectura | Suprimir/consolidar/excluir solo evita o agrupa marcas; no modifica el sistema. | ✅ |
| IV — remediación de plantillas; marcas del operador | Sin cambios en remediación. Se endurece la persistencia de marcas (FR-011). Ninguna supresión usa IA como única base (FR-009). | ✅ |
| V — detección exhaustiva estándar | Las exclusiones NO deben ocultar lo desplegado; un match parcial (firma inválida/ruta anómala) se sigue evaluando (FR-003/FR-010). La consolidación conserva todas las ubicaciones como evidencia. | ✅ con pruebas de no-regresión |
| VI — esquema aditivo consolidable | Se agregan campos aditivos (evidencia de confianza, ubicaciones consolidadas, motivo de exclusión); bump menor del esquema. | ✅ |
| VII — deps mínimas, secretos enmascarados | Cero deps nuevas en el escáner; el build mantiene Go/deps al día (FR-018). | ✅ |

**Resultado**: sin violaciones. La única zona sensible (V: no ocultar amenazas reales) se cubre con FR-003/FR-010 y SC-002/SC-008 (conjuntos de prueba de suplantación y de "desplegado fuera de exclusiones").

## Project Structure

### Documentation (this feature)

```
specs/013-trusted-baseline-fp/
├── spec.md
├── plan.md
├── research.md
├── data-model.md
├── contracts/
│   ├── baseline-and-exclusions.md
│   └── report-schema-delta.md
├── quickstart.md
└── checklists/requirements.md
```

### Source Code (repository root)

```
internal/
├── detectors/malware/scope.go        # FR-015: lista de exclusión (dev/tool/snapshot/self) en el walk
├── detectors/malware/heuristics.go   # FR-015: no disparar en dirs excluidos
├── detectors/ospackages|appdeps/     # FR-017: auto-exclusión del propio componente
├── trustbaseline/ (nuevo)            # FR-001/003: carga del baseline + verificación de firma offline
├── inspect/signature_*.go            # (ya existe) verificación Authenticode reusada
├── report/aggregate.go               # FR-014: consolidación por vuln+paquete+versión
├── cli/scan.go                       # FR-016: incremental por defecto (--fresh para desactivar)
pkg/reportschema/                     # FR-005/014: campos aditivos (evidencia confianza, ubicaciones)
dbbuilder/
├── trustcurate/ (nuevo)              # FR-008/009: curación del baseline en el build (IA opcional, verificada)
└── sources/                          # catálogos conocidos-buenos autoritativos
Makefile / scripts/package.sh         # FR-018: mantener Go/deps al día; govulncheck sin alertas
schemas/report.schema.json            # bump aditivo
```

**Structure Decision**: single project (un binario), extendiendo módulos existentes. Dos paquetes nuevos: `internal/trustbaseline` (consumo offline del baseline + verificación de firma) y `dbbuilder/trustcurate` (curación en el build). El resto son extensiones de detectores/report/cli existentes.

## Complexity Tracking

| Riesgo | Mitigación |
|--------|------------|
| Ocultar una amenaza real por exclusión/supresión demasiado amplia | Pruebas de suplantación (SC-002) y de "desplegado fuera de exclusiones" (SC-008); match exige firma válida + ruta canónica; lista de exclusión acotada y versionada |
| La IA del build mete una entrada falsa al baseline | FR-009: cada candidato se verifica de forma determinista (firma/catálogo) antes de embeber; la IA nunca es la única base |
| Consolidación que pierda ubicaciones | Todas las ubicaciones se conservan como evidencia (FR-014); golden tests |
| Incremental por defecto rompa flujos de "scan fresco" | Flag `--fresh` explícito; el proyecto anterior nunca se corrompe (spec 009) |
