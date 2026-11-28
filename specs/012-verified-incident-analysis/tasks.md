---
description: "Task list for feature 012 — Verificación de incidentes (soluciones reales, no adivinadas)"
---

# Tasks: Verificación de incidentes — soluciones reales, no adivinadas

**Input**: Design documents from `/specs/012-verified-incident-analysis/`

**Prerequisites**: plan.md, spec.md, research.md, data-model.md, contracts/verification.md, contracts/report-schema-delta.md, quickstart.md

**Tests**: Incluidas. Es una herramienta de seguridad y el objetivo es **reducir falsos positivos de
forma medible** (SC-006): cada regla de confianza/aplicabilidad lleva pruebas con fixtures etiquetados.

**Organization**: Por user story (US1 P1, US2 P1, US3 P1, US4 P2), cada una verificable de forma
independiente.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: Puede ir en paralelo (archivo distinto, sin dependencias pendientes)
- **[Story]**: US1 / US2 / US3 / US4 (Setup, Foundational y Polish sin etiqueta)
- Rutas reales incluidas. **Esquema aditivo 1.6.0 → 1.7.0.**

## Guardarraíles (aplican a toda tarea)

- **Principio I** — sin red en el análisis; toda verificación con datos ya presentes en la `.sadb`;
  `tests/nonet` verde.
- **Principio III** — solo lectura; **no ejecutar ni sandboxear** archivos para "confirmar" malware;
  soluciones solo de **plantillas versionadas** (FR-017).
- **Sin IA** — confianza/verificación por reglas y datos; la prueba "corre sin IA" (spec 011) se mantiene.
- **Honestidad** — preferir `suspected`/`unverifiable`/`no_fix` antes que afirmar de más; no reducir
  detección, cambiar cómo se afirma.
- **Idioma** — confianza, evidencia y mensajes en español.

---

## Phase 1: Setup (Shared Infrastructure)

- [X] T001 Ejecutar `make build`, `make test` y `make lint`; confirmar línea base verde y anotar los puntos de inserción (`internal/vulndb/match.go`, `pkg/reportschema/types.go` y `fixplan`, `internal/detectors/malware`, `internal/findings`, `internal/report`).
- [X] T002 Correr las puertas (`go test -tags integration ./tests/nonet/ ./tests/schema/`, `outfscheck`, y la prueba "corre sin IA" de la 011) y confirmar verde, para atribuir regresiones a esta feature.

---

## Phase 2: Foundational (Blocking Prerequisites)

**Purpose**: El modelo de datos aditivo (confianza + evidencia + disponibilidad de fix) que todas las
historias usan.

**⚠️ CRITICAL**: Ninguna historia empieza hasta completar esto.

- [X] T003 En `pkg/reportschema/types.go`, añadir el enum cerrado de confianza por hallazgo: `Confidence` con `confirmed | probable | suspected | unverifiable` (data-model.md), y el tipo `Signal{ Kind, Source string; Strength string /* strong|weak */ }` + campo `EvidenceSignals []Signal` en `Finding` (aditivos, `omitempty`); bump `SchemaVersion` a `1.7.0`.
- [X] T004 En `pkg/reportschema/types.go`, añadir en `Fix` el campo `FixAvailability` con `available | no_fix | no_fix_data | dev_only | not_applicable` (aditivo; deriva de `ToVersion`/`ToVersionDev`/`pkg-unfixed`, no los reemplaza). `no_fix` = el aviso afirma que no hay corrección; `no_fix_data` = el aviso no trae el dato (no se pudo determinar).
- [X] T005 Actualizar `schemas/report.schema.json` aditivamente: enums `confidence`, `evidence_signals` (con `kind`, `source`, `strength: strong|weak`) en finding, y `fix_availability` (`available|no_fix|no_fix_data|dev_only|not_applicable`) en fix; `required` existentes sin cambios.
- [X] T006 En `tests/schema/`, cobertura de los enums nuevos (`confidence`, `strength`, `fix_availability` aceptan solo sus valores) y confirmar que los golden 1.6.0 siguen válidos (aditivo).

**Checkpoint**: el esquema 1.7.0 valida confianza/evidencia/disponibilidad de fix.

---

## Phase 3: User Story 1 - Malware confirmado vs. sospechoso (Priority: P1) 🎯 MVP

**Goal**: Corroborar señales y clasificar cada malware como confirmado o sospechoso, con menos ruido.

**Independent Test**: hash conocido → confirmado con evidencia; heurística débil → sospechoso separado;
sin hash/firma nunca confirmado; archivo legítimo no es amenaza.

### Tests for User Story 1

- [X] T007 [P] [US1] En `internal/detectors/malware/` (o `internal/malintel`), test de corroboración: hash conocido o firma → `confirmed`; ≥2 señales fuertes → `confirmed` con la evidencia listando todas (FR-001/FR-002); solo heurística → `suspected`, **nunca** `confirmed` (FR-004).

### Implementation for User Story 1

- [X] T008 [US1] En `internal/malintel`/`internal/detectors/malware`, implementar las reglas deterministas de confianza de malware a partir de `MalwareIntel.Confidence` y `Matches[].Engine` (hash/yara/heuristic): mapear a `confirmed|probable|suspected` y poblar `EvidenceSignals` con cada señal (kind, source, strength) (FR-001/FR-002/FR-004).
- [X] T009 [US1] Asegurar que los `suspected` NO se cuenten como amenazas confirmadas en los resúmenes/conteos (FR-003); reutilizar la agrupación confirmado/heurístico de la spec 010 y alinear el vocabulario con el enum `Confidence`.

**Checkpoint**: el operador distingue malware confirmado de sospechoso con evidencia. MVP.

---

## Phase 4: User Story 2 - La vulnerabilidad aplica de verdad (Priority: P1)

**Goal**: Afirmar una vuln solo si la versión instalada está realmente en el rango del componente
correcto; marcar "no verificable" lo no comparable (en vez de descartar en silencio).

**Independent Test**: versión en rango → se reporta; corregida/fuera de rango → no; otro ecosistema → no;
versión no comparable → `unverifiable`.

### Tests for User Story 2

- [X] T010 [P] [US2] En `internal/vulndb/match_test.go`, tests: versión **en rango** → match; **ya corregida/fuera de rango** → sin match (FR-007); coincidencia de nombre en **otro ecosistema** → sin match (FR-006); versión **no comparable** → señal `unverifiable`, no descarte silencioso (FR-008).

### Implementation for User Story 2

- [X] T011 [US2] En `internal/vulndb/match.go`, cambiar el caso de **versión no comparable** (hoy `return nil`): en vez de descartar en silencio, devolver una señal de **no verificable** (con motivo) para que el hallazgo salga con `Confidence = unverifiable` (FR-008). Mantener intacta la verificación de rango/ecosistema existente (FR-005/FR-006/FR-007).
- [X] T012 [US2] En `internal/findings` (ensamblado del hallazgo de vulnerabilidad), derivar `Confidence` desde el veredicto de `Match`: versión dentro de un **rango cerrado** `[introduced, fixed)` (o versión explícita afectada) → `confirmed`; rango **abierto** (solo `introduced`, sin `fixed`/`last_affected`) → `probable`; no comparable → `unverifiable`; y poblar `EvidenceSignals` (version_in_range, advisory, kev) (FR-012). Los `unverifiable` son **informativos** y de **baja prioridad**: NO cuentan como vulnerabilidades confirmadas ni inflan el resumen/conteo (FR-008, coherente con SC-006).

**Checkpoint**: las vulnerabilidades reportadas aplican de verdad; lo no verificable se dice.

---

## Phase 5: User Story 3 - Fix real y utilizable (Priority: P1)

**Goal**: Recomendar solo un fix que exista y aplique; cuando no haya fix real, decirlo con honestidad y
sin comando falso.

**Independent Test**: con fix publicado → recomienda la versión real; sin fix → `no_fix` con mitigación,
sin upgrade falso; solo dev → `dev_only`.

### Tests for User Story 3

- [X] T013 [P] [US3] En `pkg/reportschema/fixplan/fixplan_test.go`, tests: vuln con versión corregida publicada → `fix_availability = available` y recomienda esa versión (FR-009); sin corrección (`pkg-unfixed`) → `no_fix`, **sin** comando de upgrade (FR-010); corregida solo dev (`ToVersionDev`) → `dev_only` (FR-011).

### Implementation for User Story 3

- [X] T014 [US3] En `pkg/reportschema/fixplan/fixplan.go`, fijar `FixAvailability` de cada solución a partir de lo existente: `ToVersion` presente y no dev → `available`; `ToVersionDev` → `dev_only`; grupo `pkg-unfixed` → distinguir **`no_fix`** (el aviso afirma que no hay corrección) de **`no_fix_data`** (el aviso aplicable no trae campo de versión corregida: hueco de datos → no afirmar "no hay fix", bajar confianza) (FR-009/FR-010/FR-011; X1).
- [X] T015 [US3] Para `no_fix`/`dev_only`/`not_applicable`, asegurar que la solución NO presente un comando de actualización como válido, y que ofrezca mitigación/vigilancia (acción manual), con texto honesto (FR-010).

**Checkpoint**: el reporte nunca recomienda un fix que no existe o no aplica.

---

## Phase 6: User Story 4 - Confianza + evidencia consistentes (Priority: P2)

**Goal**: Cada incidente (malware y vuln) expone su confianza y evidencia con el mismo vocabulario.

**Independent Test**: varios incidentes muestran `confidence` + `evidence_signals` consistentes; los de
baja confianza explican por qué.

### Tests for User Story 4

- [X] T016 [P] [US4] En `internal/report/*_test.go`, test: un reporte con malware y vulnerabilidades muestra `confidence` + evidencia con el **mismo vocabulario** para ambos tipos (FR-012/FR-013), y los de baja confianza indican por qué (FR-014).

### Implementation for User Story 4

- [X] T017 [US4] En `internal/report/html.go` + plantilla, mostrar por hallazgo su `confidence` (etiqueta en español) y sus `evidence_signals` (señal, fuente, fuerza), de forma consistente entre malware y vulnerabilidad; alinear con la presentación de confianza de la spec 010.
- [X] T018 [US4] Añadir las etiquetas en español de `confidence` (`i18n`) — confirmado / probable / sospechoso / no verificable — y de `fix_availability` (disponible / sin corrección publicada / no se pudo determinar el fix / solo desarrollo / no aplicable).

**Checkpoint**: transparencia total: cada incidente dice en qué se basa.

---

## Phase 7: Polish & Cross-Cutting Concerns

- [X] T019 [P] Confirmar `go test -tags integration ./tests/nonet/` verde y la prueba "corre sin IA" (spec 011): la verificación no agrega red ni IA (FR-015).
- [X] T020 [P] Confirmar `make lint` (incl. `outfscheck`) verde — solo lectura, escrituras en dirs propios.
- [X] T021 **Reducción de falsos positivos (SC-006):** armar un **conjunto fijo de fixtures etiquetados** (cada caso marcado verdadero/falso positivo, malware y vulnerabilidad) en `testdata/`, y una prueba que cuente los falsos positivos con el comportamiento **previo** vs el **nuevo** sobre ese mismo conjunto; debe haber **estrictamente menos** FPs **sin perder ningún verdadero positivo**; los `unverifiable` no cuentan como positivos.
- [X] T022 Ejecutar los 6 escenarios de `quickstart.md` de extremo a extremo y confirmar cada resultado (confirmado vs sospechoso, aplica/no aplica/no verificable, fix real/no_fix/dev, confianza consistente, sin red/IA).
- [X] T023 Actualizar `docs/` y el esquema del reporte: documentar `confidence`, `evidence_signals` y `fix_availability`, y el bump aditivo a 1.7.0.

---

## Dependencies & Execution Order

### Phase Dependencies

- **Setup (F1)**: sin dependencias.
- **Foundational (F2)**: depende de Setup. El esquema 1.7.0 (T003–T006) **bloquea todas las historias**.
- **US1 (P1) MVP**: tras F2; confianza de malware (reusa `MalwareIntel`).
- **US2 (P1)**: tras F2; aplicabilidad en `Match` + confianza de vuln.
- **US3 (P1)**: tras F2 **y** US2 (la disponibilidad de fix se apoya en el match/aviso).
- **US4 (P2)**: tras F2 **y** US1/US2 (necesita que los hallazgos ya traigan `confidence`/evidencia para
  mostrarlos consistentes).
- **Polish (F7)**: tras las historias deseadas.

### Parallel Opportunities

- Tests por historia `[P]`: T007 (US1), T010 (US2), T013 (US3), T016 (US4).
- US1 y US2 tocan áreas distintas (malware vs vulndb) → pueden avanzar en paralelo tras F2.
- US3 depende de US2; US4 depende de US1+US2.
- Polish T019/T020 `[P]`.

---

## Parallel Example: tests por historia

```bash
Task: "Corroboración de malware en internal/detectors/malware/"   # T007 (US1)
Task: "Aplicabilidad/no-verificable en internal/vulndb/match_test.go"  # T010 (US2)
Task: "Disponibilidad de fix en fixplan_test.go"                 # T013 (US3)
```

---

## Implementation Strategy

### MVP First (User Story 1)

1. F1 Setup + F2 Foundational (esquema 1.7.0).
2. US1 (malware confirmado vs sospechoso) → **STOP y VALIDAR** (quickstart Scenario 1).
3. Enviar como MVP (ataca la queja más fuerte: "parece que adivina el malware").

### Incremental Delivery

1. Setup + Foundational → modelo de confianza listo.
2. US1 → malware con confianza/evidencia (MVP).
3. US2 → vulnerabilidad que aplica de verdad (+ no verificable).
4. US3 → fix real / honestidad de "sin fix".
5. US4 → confianza + evidencia consistentes en el reporte.
6. Polish → puertas, falsos positivos medibles, quickstart, docs.

---

## Notes

- `[P]` = archivos distintos, sin dependencias.
- **Sin IA, sin red, sin fuentes nuevas, sin ejecutar archivos**: la feature endurece la verificación
  existente y la hace honesta.
- Esquema **aditivo** (1.7.0): no romper lectores 1.6.0.
- Commits solo cuando el operador lo pida.
