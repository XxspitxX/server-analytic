# Tasks: Reducción de falsos positivos y ruido

**Feature**: 013-trusted-baseline-fp · **Spec**: [spec.md](./spec.md) · **Plan**: [plan.md](./plan.md)

Convención: `- [ ] T### [P?] [US#?] descripción (ruta)`. `[P]` = paralelizable (archivos distintos, sin dependencias abiertas). Esquema del reporte: **1.7.0 → 1.8.0** (aditivo).

## Phase 1: Setup

- [X] T001 [P] Crear paquete `internal/trustbaseline/` con `doc.go` (consumo offline del baseline + verificación de firma)
- [X] T002 [P] Crear paquete `dbbuilder/trustcurate/` con `doc.go` (curación del baseline en el build, IA opcional)

## Phase 2: Foundational (bloquea las historias)

- [X] T003 Bump de esquema a 1.8.0 y campos aditivos en `pkg/reportschema/types.go`: `Finding.AffectedLocations []string`, `Finding.AffectedCount int`, `Finding.Suppressed bool`, `Finding.SuppressionEvidence []Signal`, `Report.ExclusionsApplied []Exclusion`, `Report.TrustBaselineVersion string`
- [X] T004 Actualizar `schemas/report.schema.json` con los campos aditivos y reglas: `affected_count` ≥ 1 cuando hay `affected_locations`; `suppression_evidence` requerido cuando `suppressed = true`; `schema_version` = "1.8.0"
- [X] T005 [P] `tests/schema/schema_test.go`: `TestSchema1_8_0Fields` (valida los campos nuevos; un golden 1.7.0 sigue siendo válido)
- [X] T006 Definir `ExclusionList` + **set semilla versionado** en `internal/trustbaseline/exclusions.go`: historial/snapshots (`~/.claude/file-history`, `**/.history`), VCS (`.git`), cachés (`~/.cache`, `**/node_modules/.cache`, `**/.gradle/caches`), SDKs/toolchains (`~/Android/Sdk`, `~/go/pkg/mod`, `**/.rustup`), y la identidad propia de la herramienta (FR-015/U1)
- [X] T007 Definir `TrustBaselineEntry` (os, publisher, canonical_paths, known_good_hashes, baseline_version, evidence) y su cargador embebido/empaquetado en `internal/trustbaseline/baseline.go`

## Phase 3: User Story 5 — Un hallazgo por paquete, sin directorios de dev (P1) 🟢 MVP

**Objetivo**: mayor reducción de ruido (stdlib ×2447, Xml ×265) + eliminar los FPs de malware de `~/.claude/file-history`.
**Test independiente**: mismo paquete en N rutas → 1 hallazgo con N ubicaciones; árbol con file-history/testdata → 0 malware desde ahí; muestra desplegada fuera sí se detecta.

- [X] T008 [US5] Integrar `ExclusionList` en el walk de malware (`internal/detectors/malware/scope.go`): omitir `dir_patterns` antes de escanear
- [X] T009 [US5] Aplicar exclusiones en `internal/detectors/malware/heuristics.go` (no disparar heurísticas en dirs excluidos)
- [X] T010 [US5] Aplicar exclusiones al escaneo de dependencias de código **no desplegado** en `internal/detectors/appdeps/appdeps.go` (y filesystem donde aplique)
- [X] T011 [US5] Pasada de consolidación en `internal/report/aggregate.go`: agrupar por `vuln_id`+`package`+`version` → `AffectedLocations`/`AffectedCount`; Go `stdlib`/toolchain por versión de Go
- [X] T012 [US5] Asegurar que el resumen y el exit code cuenten una vulnerabilidad consolidada **una vez** (`internal/report/aggregate.go` + `Summarize`)
- [ ] T013 [P] [US5] Render de hallazgos consolidados en `internal/report/html.go` y `templates/report.html.tmpl` (mostrar `affected_count` + ubicaciones)
- [X] T014 [P] [US5] Tests de exclusiones en `internal/detectors/malware/scope_test.go`: file-history/testdata/SDK → 0 malware; muestra desplegada fuera sí se detecta (SC-008)
- [X] T015 [P] [US5] Tests de consolidación en `internal/report/aggregate_test.go`: N ubicaciones → 1 hallazgo, contado una vez (SC-007)

## Phase 4: User Story 1 — Procesos del sistema firmados no se marcan como malware (P1)

**Objetivo**: en Windows, procesos firmados por Microsoft en rutas canónicas no generan malware.
**Test independiente**: `svchost.exe` firmado → sin hallazgo; homónimo sin firma válida → se evalúa; offline.

- [ ] T016 [US1] Implementar la verificación de confianza en `internal/trustbaseline/verify.go`: match del baseline + firma vía `internal/inspect.SystemSignature` → `trusted`/`partial`/`unknown`/`not-evaluable` (contrato `contracts/baseline-and-exclusions.md`)
- [ ] T017 [US1] Integrar el check de confianza en `internal/detectors/malware/malware.go`: si `trusted` (firma válida + publisher esperado + ruta canónica) → **suprimir por completo** el hallazgo y adjuntar `SuppressionEvidence` (TrustSignal)
- [ ] T018 [US1] `partial` (firma inválida/ruta anómala/hash desconocido) → NO suprimir; señal de riesgo opcional "coincide con baseline pero la firma no valida" (FR-010)
- [ ] T019 [US1] `not-evaluable` (plataforma sin soporte de firma) → "no evaluado" con motivo, sin suprimir, en `internal/detectors/malware/malware.go` (FR-013)
- [ ] T020 [P] [US1] Tests en `internal/trustbaseline/verify_test.go`: firmado suprimido; homónimo sin firma evaluado; determinista y sin red (SC-001/SC-002/SC-004)

## Phase 5: User Story 2 — Un falso positivo reconocido no reaparece (P1)

**Objetivo**: lo suprimido/marcado no vuelve a salir ni pide "corregirlo".
**Test independiente**: re-analizar no resucita lo suprimido/marcado; el plan no trae comando destructivo para componentes del baseline.

- [ ] T021 [US2] Corregir la persistencia de las marcas del operador entre análisis en todas las plataformas (incl. Windows) en `internal/report/` (marcas/`applyOperatorMarks`) y estabilizar el fingerprint (FR-011)
- [ ] T022 [US2] Guard en `pkg/reportschema/fixplan/fixplan.go`: un componente del baseline/suprimido NO genera comandos de cuarentena/borrado (FR-007)
- [ ] T023 [P] [US2] Tests en `internal/report/reconcile_test.go` y `fixplan_test.go`: re-scan no resucita lo suprimido/marcado; sin comando destructivo para baseline (SC-003)

## Phase 6: User Story 6 — Incremental por defecto, sin auto-detección (P2)

**Objetivo**: el menú reconcilia por defecto; el escáner no se reporta a sí mismo; el build no alerta.
**Test independiente**: dos scans por menú sin flags → lo resuelto no reaparece; 0 hallazgos sobre `server-analytic`; vuln-check limpio.

- [X] T024 [US6] Invertir el default de `--update` a incremental en `internal/cli/scan.go` y agregar `--fresh` para forzar análisis desde cero; con esto el ciclo "comando correcto → re-análisis marca `resolved`" queda por defecto, reutilizando la verificación/reconciliación de spec 009 (FR-016/FR-019)
- [X] T025 [US6] Ajustar `scripts/analyze.sh` y la ayuda del menú para el incremental por defecto
- [X] T026 [US6] Auto-exclusión en `internal/detectors/appdeps` y `filesystem`: identificar el propio ejecutable/módulo (`os.Executable` + ruta de módulo `server-analytic`) y excluir sus archivos/deps empaquetados (FR-017)
- [ ] T027 [US6] Poblar `Report.ExclusionsApplied` y `Report.TrustBaselineVersion` en `internal/report/aggregate.go`
- [ ] T028 [P] [US6] Mantener Go/deps al día: objetivo `deps-update` en `Makefile` + doc; verificar que `make vuln-check` queda sin alertas (FR-018)
- [ ] T029 [P] [US6] Tests: `tests/integration/rescan_test.go` (dos scans, no reaparece; actualizar aserción de esquema a 1.8.0) + test de auto-exclusión en `internal/detectors/appdeps/appdeps_test.go` (SC-009/SC-010)

## Phase 7: User Story 3 — Baseline curado en el build (IA opcional), auditable (P2)

**Objetivo**: curación reproducible; cada entrada verificada; evidencia visible.
**Test independiente**: la curación produce baseline versionado; candidato solo-IA se rechaza; evidencia presente.

- [ ] T030 [US3] Implementar `dbbuilder/trustcurate/curate.go`: proponer candidatos desde catálogos autoritativos + (opcional) IA
- [ ] T031 [US3] Verificar cada candidato de forma determinista (firma/publisher o hash en catálogo) antes de incluir; rechazar entradas respaldadas solo por IA (FR-009)
- [ ] T032 [US3] Emitir baseline **versionado y reproducible** (mismos insumos → mismo hash) y conectarlo al build/`.sadb` (`dbbuilder/build.go`, `scripts/package.sh`)
- [ ] T033 [US3] Render consistente de la evidencia de supresión en `internal/report/html.go` (por qué se confió), reutilizando el vocabulario de spec 012
- [ ] T034 [P] [US3] Tests en `dbbuilder/trustcurate/curate_test.go`: curación reproducible; candidato solo-IA rechazado; evidencia presente (SC-005/SC-006)

## Phase 8: User Story 4 — Marcar y promover falsos positivos (P3)

**Objetivo**: marcas persisten y se pueden exportar como candidatas a verificar.
**Test independiente**: marca persiste; candidato exportado entra al build como "a verificar".

- [ ] T035 [US4] Exportar las marcas de falso positivo del operador como **candidatas** del baseline (nunca confianza automática) en `internal/cli`/`internal/report`
- [ ] T036 [US4] Ingerir candidatas exportadas en `dbbuilder/trustcurate` como "a verificar" (no confianza directa)
- [ ] T037 [P] [US4] Tests: la marca persiste; la candidata exportada entra como "a verificar" (`internal/report/*_test.go`, `dbbuilder/trustcurate/*_test.go`)

## Phase 9: Polish & Cross-Cutting

- [ ] T038 [P] i18n: etiquetas en `internal/i18n/es.yaml` para señales de confianza, exclusiones y supresión
- [ ] T039 [P] Docs: `README.md` y `docs/ARQUITECTURA.md` (reducción de FP/ruido, incremental por defecto, baseline/curación)
- [X] T040 `tests/nonet` verde: el escáner no importa red ni IA (incluida la nueva ruta de confianza)
- [X] T041 `make lint` sin issues; `go test ./...` + módulo `pkg/reportschema` + `tests/schema` verdes
- [ ] T042 [P] Medir SC-007 (caída del conteo por consolidación) y SC-008 (0 malware desde dirs de dev) sobre fixtures etiquetadas en `tests/integration/falsepos_test.go`
- [ ] T043 `tests/integration`: escenarios del `quickstart.md` en debian (+ fixture Windows para firma)
- [ ] T044 [P] `tests/integration/fixloop_test.go`: ciclo end-to-end — hallazgo real → ejecutar su comando de corrección correcto → re-análisis incremental → el hallazgo queda `resolved` y no reaparece; regenerar solo el HTML no altera el estado (FR-019/SC-011, C1)

## Dependencies

- **Setup (T001-T002)** → **Foundational (T003-T007)** → historias.
- **US5 (P1, MVP)** y **US1 (P1)** dependen de T003-T007 (esquema, ExclusionList, TrustBaselineEntry).
- **US2 (P1)** depende de US1/US5 (hay que tener qué suprimir/consolidar para probar que no reaparece).
- **US6 (P2)** independiente salvo T027 (campos del reporte, foundational).
- **US3 (P2)** produce el baseline que US1 consume; US1 puede arrancar con un baseline mínimo de prueba y US3 lo amplía.
- **US4 (P3)** depende de US3 (flujo de curación) y de las marcas (US2).
- **Polish** al final.

## Parallel Execution Examples

- Foundational: T005 (schema test) en paralelo con T006/T007 (tipos) una vez hecho T003/T004.
- US5: T013, T014, T015 en paralelo (render vs tests, archivos distintos) tras T008-T012.
- US1: T020 en paralelo tras T016-T019.
- Polish: T038, T039, T042 en paralelo.

## Implementation Strategy (MVP primero)

1. **MVP = US5** (consolidación + exclusiones): ataca el 90% del ruido real de los reportes (stdlib, file-history, testdata) con el menor esfuerzo. Entregable e independientemente testeable.
2. Luego **US1** (baseline/firma Windows) y **US2** (no reaparece) para cerrar los P1.
3. **US6** (incremental + auto-exclusión + build) en paralelo donde no choque.
4. **US3** (curación en build) amplía la cobertura del baseline.
5. **US4** (promover marcas) y **Polish** al final.
