---
description: "Task list for feature 011 — Análisis y detección de vulnerabilidades más profundos"
---

# Tasks: Análisis y detección de vulnerabilidades más profundos

**Input**: Design documents from `/specs/011-deepen-vuln-analysis/`

**Prerequisites**: plan.md, spec.md, research.md, data-model.md, contracts/detection-coverage.md, contracts/report-schema-delta.md, quickstart.md

**Tests**: Incluidas. Es una herramienta de seguridad: cada detector lleva pruebas con fixtures
(Constitución, Flujo de Desarrollo) y las puertas (sin red, solo lectura, esquema, **sin IA**) son no
negociables.

**Organization**: Por user story (US1 P1, US2 P1, US3 P2, US4 P2), cada una implementable y verificable
de forma independiente.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: Puede ir en paralelo (archivo distinto, sin dependencias pendientes)
- **[Story]**: US1 / US2 / US3 / US4 (Setup, Foundational y Polish sin etiqueta)
- Rutas reales incluidas. Convención de IDs de regla: `SA-<ÁREA>-<SEG>-NNN` (segmento medio = SO `LNX`/`WIN`/`MAC` o subtipo, p. ej. `SA-FS-SEC-001`), patrón `^SA-[A-Z]+-[A-Z0-9]+-[0-9]{3}$`.

## Guardarraíles (aplican a toda tarea)

- **Principio I** — sin red, sin puertos; el firewall y los servicios se **leen**, no se prueban;
  `tests/nonet` verde.
- **Principio III** — solo lectura; **nunca** login en vivo, fuerza bruta ni explotación; escrituras
  solo en dirs propios (`outfscheck` verde).
- **Sin IA (FR-013/FR-015)** — todo por reglas/listas embebidas; el análisis corre completo en un
  entorno **sin vLLM ni IA local**.
- **Principio VII** — secretos siempre enmascarados (ruta, tipo, fragmento), nunca el valor.
- **FR-014** — no se copia código de ARTEX (AGPL-3.0); reglas y detectores propios.
- **Idioma** — hallazgos, guía y mensajes en español.

---

## Phase 1: Setup (Shared Infrastructure)

**Purpose**: Línea base verde y ubicación de los puntos de inserción.

- [X] T001 Ejecutar `make build`, `make test` y `make lint`; anotar la línea base y los puntos de inserción (registro `internal/detectors/registry/registry.go`, exposición/firewall en `internal/detectors/ports/`, packs de remediación `internal/rules/packs/`, esquema `pkg/reportschema/types.go`).
- [X] T002 Correr las puertas (`go test -tags integration ./tests/nonet/ ./tests/schema/`, `outfscheck`) y confirmar verde, para atribuir regresiones a esta feature.

---

## Phase 2: Foundational (Blocking Prerequisites)

**Purpose**: El bloque de esquema aditivo (`attack_paths`) y el andamiaje de reglas embebidas que US3 y
las nuevas clases reutilizan. Sin esto no se puede serializar la correlación ni validar.

**⚠️ CRITICAL**: Ninguna historia (Fase 3+) que dependa del esquema empieza hasta completar esto.

- [X] T003 En `pkg/reportschema/types.go`, añadir el tipo `AttackPath{ ID, Title, Severity, Why string; FindingFingerprints []string; ConditionsMet bool }` y el campo aditivo `AttackPaths []AttackPath` en `Report` (opcional, `omitempty`); bump `SchemaVersion` a `1.6.0` (data-model.md; contracts/report-schema-delta.md).
- [X] T004 Actualizar `schemas/report.schema.json` aditivamente: `attack_paths` como propiedad de nivel superior opcional; `id` con patrón `^SA-PATH-[0-9]{3}$`, `severity` con el enum existente, `finding_fingerprints` array de strings; `required` existentes sin cambios.
- [X] T005 En `tests/schema/`, añadir cobertura de `attack_paths` (ids válidos/ inválidos, enum de severidad, fingerprints presentes) y confirmar que los golden 1.5.0 siguen válidos (aditivo).
- [X] T006 Crear el andamiaje de reglas embebidas y versionadas para la correlación y las nuevas clases (listas de hashes de default, directivas inseguras conocidas) como datos embebidos (`go:embed`) en los paquetes que los usan; sin dependencias de runtime nuevas (FR-013).

**Checkpoint**: el esquema 1.6.0 valida `attack_paths`; el andamiaje de reglas existe.

---

## Phase 3: User Story 1 - Superficie de ataque con contexto (Priority: P1) 🎯 MVP

**Goal**: Cada servicio expuesto trae interfaz, versión, CVE y efecto del firewall, y su prioridad
refleja la exposición real — todo por lectura, sin sondear.

**Independent Test**: Un servicio vulnerable en 0.0.0.0 con firewall abierto se reporta expuesto, con
versión, CVE y prioridad alta; uno en loopback, con menor prioridad, sin ocultarse; sin conexión al
servicio.

### Tests for User Story 1

- [X] T007 [P] [US1] En `internal/detectors/ports/ports_test.go`, test con fixtures: un servicio en 0.0.0.0 con versión vulnerable y firewall abierto produce `evidence.bind_interface`, `externally_reachable=true`, `service_version`, CVE y prioridad alta (FR-001/FR-003).
- [X] T008 [P] [US1] En `internal/detectors/ports/firewall_test.go`, test: el estado del firewall se incorpora como factor de exposición en la prioridad (FR-002).

### Implementation for User Story 1

- [X] T009 [US1] En `internal/detectors/ports/ports.go`, enriquecer el hallazgo de servicio con `bind_interface`, `externally_reachable`, `service_version` (tomada de inventario/archivos, NUNCA sondeando — Principio I) en `evidence` (data-model.md).
- [X] T010 [US1] Mapear `service_version` → CVE contra la base de vulnerabilidades offline existente y adjuntar `vuln_ids` al hallazgo cuando haya coincidencia (FR-001).
- [X] T011 [US1] En `internal/detectors/ports/` (y el cálculo de prioridad), hacer que la exposición real (fuera de loopback + versión vulnerable + firewall abierto) suba la prioridad y loopback la baje, sin ocultar el hallazgo (FR-002/FR-003).

**Checkpoint**: la exposición pasa de "dato" a "riesgo priorizado". MVP.

---

## Phase 4: User Story 2 - Credenciales/accesos débiles por inspección (Priority: P1)

**Goal**: Detectar cuentas sin contraseña, hashes de default conocidos, SSH inseguro y secretos con
permisos abiertos — por lectura, sin probar nada.

**Independent Test**: Sembrar cuenta sin contraseña + SSH `PermitRootLogin yes` + secreto en texto
plano; los tres se detectan con remediación; el secreto aparece enmascarado; cero intentos de login.

### Tests for User Story 2

- [X] T012 [P] [US2] En `internal/detectors/accounts/accounts_test.go`, test: cuenta sin contraseña y hash de default conocido (lista embebida) se detectan; **ningún** intento de autenticación (FR-004/FR-005).
- [X] T013 [P] [US2] En `internal/detectors/hardening/`, test: SSH `PermitRootLogin yes`/`PasswordAuthentication yes` se detecta como config insegura.
- [X] T014 [P] [US2] En `internal/detectors/filesystem/`, test: un secreto con permisos abiertos se reporta **enmascarado** (ruta, tipo, fragmento), nunca el valor (FR-006).

### Implementation for User Story 2

- [X] T015 [US2] En `internal/detectors/accounts/`, detectar: contraseñas vacías / cuentas mal deshabilitadas; y comparar por **igualdad exacta** contra la **lista embebida de hashes de default** (T006) — solo hashes **sin sal** o **publicados**. Los hashes **salados no-default** NO se comparan ni se adivinan (solo política). Nuevos IDs `SA-ACCT-*` (FR-004, research R2).
- [X] T016 [US2] En `internal/detectors/hardening/checks.go`, añadir comprobaciones de autenticación insegura (SSH y equivalentes) con sus `SA-HARD-*` IDs.
- [X] T017 [US2] En `internal/detectors/filesystem/`, ampliar la detección de secretos/credenciales en archivos con permisos abiertos, enmascarando siempre (FR-006); reusar el enmascarado existente (`internal/redact`).
- [X] T018 [US2] Añadir los packs de remediación (`internal/rules/packs/*.yaml`) para los nuevos IDs de US2, con pasos y verificación (FR-011).

**Checkpoint**: accesos débiles detectados por inspección, sin pentester.

---

## Phase 5: User Story 3 - Caminos de ataque por reglas (Priority: P2)

**Goal**: Una correlación determinista que arma caminos de ataque a partir de los hallazgos y los
prioriza, sin IA.

**Independent Test**: Hallazgos que cumplen una regla de camino producen un `attack_path` con su
explicación y el plan lo pone primero; quitar una condición hace desaparecer el camino.

### Tests for User Story 3

- [X] T019 [P] [US3] En `internal/findings/paths_test.go`, test: un conjunto de hallazgos que cumple TODAS las condiciones de una regla emite un `attack_path` con título, `why` y fingerprints; faltando una condición, NO se emite (cero especulación, FR-007/FR-008). Determinista: mismas entradas ⇒ mismos caminos (FR-015).

### Implementation for User Story 3

- [X] T020 [US3] Crear `internal/findings/paths.go`: motor de correlación que aplica **reglas versionadas embebidas** (T006) sobre los hallazgos; cada regla declara condiciones y, si TODAS se cumplen, emite `AttackPath` con `conditions_met=true`; la `severity` del camino = **la máxima de sus hallazgos miembros** (una regla puede subirla, nunca bajarla); coincidencia lineal acotada (presupuesto de tiempo).
- [X] T021 [US3] Definir el set inicial de reglas de camino (p. ej. "servicio expuesto + versión vulnerable + firewall abierto"; "secreto expuesto + cuenta que lo usa") con `SA-PATH-NNN` y su explicación en español; embebidas y versionadas.
- [X] T022 [US3] Integrar la correlación en el flujo de análisis (tras construir los hallazgos, antes del plan) y poblar `Report.AttackPaths`; que cada `finding_fingerprint` exista en `findings` (data-model.md validación).
- [X] T023 [US3] En el plan de acción priorizado (`internal/findings` / fixplan), poner primero el riesgo encadenado de los caminos de ataque (FR-009).

**Checkpoint**: el operador ve qué hallazgos se encadenan en un riesgo real.

---

## Phase 6: User Story 4 - Más clases de vulnerabilidad (Priority: P2)

**Goal**: Nuevas clases por inspección offline: TLS/cert, config de servidor web, apps/CMS
desactualizados, contenedores — con la estructura y guía estándar.

**Independent Test**: Sembrar cert TLS vencido + config web insegura + CMS viejo; los tres se detectan
con guía, offline, sin conectarse.

### Tests for User Story 4

- [X] T024 [P] [US4] En `internal/detectors/hardening/`, tests con fixtures: cert TLS vencido/cifrado débil, directiva de servidor web insegura y mala config de contenedor se detectan (FR-010).
- [X] T025 [P] [US4] En `internal/detectors/appdeps/`, test: un CMS/app web con versión vulnerable detectable por archivos se reporta con CVE de la base offline (FR-010).

### Implementation for User Story 4

- [X] T026 [US4] En `internal/detectors/hardening/`, añadir comprobaciones de TLS/certificados (vencimiento, cifrado/protocolo débil) leyendo archivos de cert/config; `SA-HARD-TLS-*`.
- [X] T027 [US4] En `internal/detectors/hardening/`, añadir comprobaciones de configuración de servidor web (directivas inseguras conocidas, lista embebida T006) y de contenedores (Dockerfile/compose/config); `SA-HARD-WEB-*`, `SA-HARD-CON-*`.
- [X] T028 [US4] En `internal/detectors/appdeps/`, detectar apps web/CMS por archivos/versión y cruzar con la base offline; `SA-DEP-*`.
- [X] T029 [US4] Añadir los packs de remediación (`internal/rules/packs/*.yaml`) para los nuevos IDs de US4 (pasos + verificación, FR-011).

**Checkpoint**: cobertura ampliada a las clases modernas que un pentest vería, offline.

---

## Phase 7: Polish & Cross-Cutting Concerns

**Purpose**: Puertas no negociables, "corre sin IA" y validación de extremo a extremo.

- [X] T030 [P] Confirmar `go test -tags integration ./tests/nonet/` verde — ninguna detección nueva abre puertos ni red (Principios I/III; FR-012).
- [X] T031 [P] Confirmar `make lint` (incl. `outfscheck`) verde — escrituras solo en dirs propios; análisis de solo lectura.
- [X] T032 Añadir una prueba de **"corre sin IA"** (FR-015/SC-005): el análisis completo —todos los detectores + correlación— se ejecuta en un entorno sin IA configurada ni alcanzable, sin degradarse ni fallar.
- [X] T033 En `tests/integration`, casos sembrados en contenedor: servicio expuesto vulnerable (US1), accesos débiles (US2), un camino de ataque (US3), y las nuevas clases (US4), confirmando detección y guía.
- [X] T034 Verificar el **presupuesto**: el análisis completo sigue dentro de ≤ 10 min / ≤ 1 CPU sostenido por defecto con las nuevas comprobaciones y la correlación (Restricciones; `tests/perf`).
- [X] T035 Actualizar `docs/` y la lista de dominios/clases cubiertas; nota de que el esquema sube a 1.6.0 (aditivo) y de que el análisis no requiere IA.

---

## Dependencies & Execution Order

### Phase Dependencies

- **Setup (F1)**: sin dependencias.
- **Foundational (F2)**: depende de Setup. El esquema `attack_paths` (T003–T005) **bloquea US3**; el
  andamiaje de reglas (T006) alimenta US2/US3/US4.
- **US1 (P1)**: tras Setup; **no depende del esquema nuevo** (usa evidencia) → puede empezar junto a F2.
  Es el MVP.
- **US2 (P1)**: tras T006 (lista de hashes/directivas embebidas).
- **US3 (P2)**: tras F2 completa (necesita `attack_paths` y el andamiaje de reglas) **y** tras tener
  hallazgos de US1/US2 para correlacionar.
- **US4 (P2)**: tras T006; independiente de US3.
- **Polish (F7)**: tras las historias deseadas.

### User Story Dependencies

- US1 es independiente (solo enriquece `ports`).
- US2 y US4 dependen de T006 (datos embebidos) pero no entre sí.
- US3 consume los hallazgos de US1/US2 (y potencialmente US4) → planificar después de US1/US2.

### Parallel Opportunities

- Tests por historia marcados `[P]` (archivos distintos): T007/T008 (US1), T012–T014 (US2), T019 (US3),
  T024/T025 (US4).
- US1 puede avanzar en paralelo con F2 (no depende del esquema nuevo).
- US2 y US4 pueden avanzar en paralelo tras T006 (detectores distintos: accounts/hardening/filesystem
  vs hardening/appdeps — coordinar en `hardening`).
- Polish T030/T031 `[P]`.

---

## Parallel Example: tests de US2

```bash
Task: "Cuentas sin contraseña / hash default en internal/detectors/accounts/accounts_test.go"  # T012
Task: "SSH inseguro en internal/detectors/hardening/"                                           # T013
Task: "Secreto enmascarado en internal/detectors/filesystem/"                                   # T014
```

---

## Implementation Strategy

### MVP First (User Story 1)

1. Fase 1 Setup (línea base verde).
2. Fase 2 Foundational (esquema 1.6.0 + andamiaje de reglas).
3. Fase 3 US1 (exposición con contexto).
4. **STOP y VALIDAR**: quickstart Scenario 1 — servicio expuesto vulnerable priorizado, loopback con
   menor prioridad, sin sondear.
5. Enviar como MVP (el salto de valor más grande y 100% lectura).

### Incremental Delivery

1. Setup + Foundational → esquema y reglas listos.
2. US1 → exposición con contexto (MVP) → validar → enviar.
3. US2 → accesos débiles por inspección → validar → enviar.
4. US3 → caminos de ataque por reglas → validar → enviar.
5. US4 → nuevas clases → validar → enviar.
6. Polish → puertas, "corre sin IA", presupuesto, docs.

---

## Notes

- `[P]` = archivos distintos, sin dependencias.
- **Sin IA en el núcleo**: toda la correlación y detección es por reglas/listas embebidas (FR-013/FR-015).
- **No crackear**: credenciales débiles = vacías / default conocido / política insegura, por inspección
  (research R2); nunca fuerza bruta (Principio III).
- Esquema **aditivo** (1.6.0): no romper lectores 1.5.0.
- Commits solo cuando el operador lo pida.
