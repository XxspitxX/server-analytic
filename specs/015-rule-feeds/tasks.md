# Tasks: Fuentes de reglas configurables y refresco simple

**Feature**: 015-rule-feeds · **Spec**: [spec.md](./spec.md) · **Plan**: [plan.md](./plan.md)

Nota: feature de **orquestación**. Ya existen: `--sources`/`parseSources` (selección), build resiliente (una fuente cae → WARN, sigue), manifiesto con `FetchedAt` por fuente, `make db-refresh` (spec 014). Lo nuevo: config persistente de fuentes + listar + menú.

## Phase 1: Setup

- [X] T001 Confirmar y documentar las piezas reutilizadas en `research.md`: `dbbuilder/cli.go` (`--sources`, `parseSources`), resiliencia del build (errgroup), `vulndb.Source.FetchedAt` (manifiesto), `make db-refresh` (spec 014)

## Phase 2: Foundational (bloquea las historias)

- [X] T002 Configuración de fuentes = `DB_SOURCES`/`--sources` (decisión del usuario 2026-11-27: SIN archivo dedicado). `make db-sources` pasa `--sources "$(DB_SOURCES)"`; default `all` → todas (FR-009). Sin secretos (credenciales siguen por flag/entorno).

## Phase 3: User Story 1 — Refrescar las reglas con un paso simple (P1) 🟢 MVP

**Objetivo**: desde `make menu`, refrescar todas las fuentes habilitadas en un paso; base firmada nueva; resiliente.
**Test independiente**: ejecutar la opción; base con fuentes al día y firma válida; si una fuente cae, las demás entran y se informa cuál falló.

- [X] T003 [US1] Exponer "Update rules" en `scripts/menu.sh` → `make db-refresh` (reutiliza `stage_database`/`db-build` con las fuentes de la config); mensaje claro de qué se actualizó / qué falló
- [X] T004 [US1] Asegurar en `Makefile` que `db-refresh`/`db-build` pasa a `--sources` las fuentes de la config (si existe), con fallback a `DB_SOURCES`/`all`
- [ ] T005 [P] [US1] Test en `dbbuilder/` (o `tests/package/`): un refresco con una fuente simulada caída completa con las demás y reporta el fallo sin abortar (FR-002/SC-002)

## Phase 4: User Story 2 — Ver y elegir qué fuentes se usan (P2)

**Objetivo**: listar las fuentes (nombre, aporte, habilitada?, última actualización) y habilitar/deshabilitar por configuración.
**Test independiente**: listar; deshabilitar una en la config; refrescar; la base no incluye esa fuente; sin config → todas.

- [X] T006 [US2] La selección de fuentes se lee de `--sources`/`DB_SOURCES` y se traduce en `parseSources`/`enabledSet` (`dbbuilder/cli.go`); default `all` (FR-004/FR-009). Sin archivo aparte (decisión del usuario).
- [X] T007 [US2] Subcomando/vista **listar fuentes** en `dbbuilder/cli.go` (`server-analytic-db sources`): nombre · aporte · habilitada? · última actualización (del manifiesto de la última base si existe) (FR-003)
- [X] T008 [US2] Objetivo `Makefile` `db-sources` (listar) y entrada en `scripts/menu.sh` para verlas
- [ ] T009 [US2] Verificar en `dbbuilder/sources/sink.go` (`AddSource`) que cada regla conserva su **origen** en el manifiesto, también con fuentes deshabilitadas (FR-008)
- [X] T010 [P] [US2] Test en `dbbuilder/cli_test.go`: la config deshabilita una fuente (la selección la omite); sin config → todas; listar devuelve nombre/estado/última actualización (FR-004/FR-003/SC-003/SC-005)

## Phase 5: Polish & Cross-Cutting

- [ ] T011 [P] Docs: `docs/USO.md` y `README.md` — flujo simple "actualizar reglas" + listar/elegir fuentes por config; recordar que es solo en el build y se distribuye por el zip
- [X] T012 `tests/nonet` verde: el análisis sigue sin red ni IA (sin regresión del Principio I/II)
- [X] T013 `make lint` sin issues; `go test ./dbbuilder/... ./...` verdes
- [ ] T014 [P] i18n en `internal/i18n/es.yaml` (si aplica) para las etiquetas nuevas del menú (actualizar reglas / listar fuentes)

## Dependencies

- **Setup/Foundational (T001-T002)** → historias.
- **US1 (refrescar)** reutiliza `db-refresh`; independiente.
- **US2 (config + listar)** depende de T002 (formato de config) y de T006 (lectura).
- **Polish** al final.

## Parallel Execution Examples

- Tests T005 y T010 en paralelo (archivos distintos) tras su implementación.
- Polish T011, T014 en paralelo.

## Implementation Strategy (MVP primero)

1. **MVP = US1** (refrescar en un paso desde el menú): reutiliza `db-refresh`; entrega el pedido central con mínimo esfuerzo.
2. **US2** (config + listar) añade el control de fuentes — el "api de reglas" manejable.
3. **Polish** (docs, i18n, compuertas) al final.
