# Tasks: Actualización de la base en servidores desplegados

**Feature**: 014-fleet-db-update · **Spec**: [spec.md](./spec.md) · **Plan**: [plan.md](./plan.md)

Nota: la feature **orquesta** piezas existentes (`vulndb.Import` atómico+firma, `stage_database`/`db-build`, `internal/fleet`, `VulnDBInfo`). El grueso es menú + columnas de flota + registro auditable, no criptografía ni canal nuevo.

## Phase 1: Setup

- [X] T001 Revisar y documentar las piezas reutilizadas en `specs/014-fleet-db-update/research.md` ya referenciadas: `internal/vulndb/activate.go` (Import/VerifySignature), `scripts/package.sh` (stage_database), `internal/fleet`, `pkg/reportschema` (VulnDBInfo)

## Phase 2: Foundational (bloquea las historias)

- [X] T002 Añadir al menú (`scripts/menu.sh`) las entradas nuevas (p. ej. "3) Update database", "4) Fleet view") y su dispatch a objetivos de Makefile, sin romper 1/2/0
- [X] T003 [P] Añadir objetivos de `Makefile` que faltan como envoltura fina: `db-refresh` (alias de `db-build`) y `db-update` (instalar una .sadb en este equipo), con ayuda `##`

## Phase 3: User Story 1 — Refrescar la base en el build (P1)

**Objetivo**: desde `make menu`, reconstruir la `.sadb` fresca, firmada y versionada; programable.
**Test independiente**: ejecutar la opción; verificar `.sadb` con versión/fecha nuevas y firma válida; si no hay cambios, informa "al día".

- [ ] T004 [US1] Exponer "refrescar base" en `scripts/menu.sh` → `make db-build` (reutiliza `stage_database`/`DB_MAX_AGE_DAYS`); mensaje claro de resultado (versión/fecha o "al día")
- [ ] T005 [US1] Documentar cómo **programarlo** regularmente (cron/tarea en la estación de build) en `docs/USO.md` (FR-001)
- [ ] T006 [P] [US1] Test en `tests/package/` o `tests/integration/`: tras refrescar, la `.sadb` tiene versión/fecha nuevas y firma verificable con la llave pública

## Phase 4: User Story 2 — Actualizar la base de un equipo, de forma segura (P1)

**Objetivo**: instalar una `.sadb` más nueva en un equipo (firma verificada, atómico, rollback) sin re-desplegar binario; registro auditable.
**Test independiente**: instalar una base firmada → activa atómica; base con firma inválida → rechazada, anterior intacta.

- [X] T007 [US2] Comando/objetivo "actualizar base de este equipo" en `cmd/server-analytic-db` + `Makefile` (`db-update`): reutiliza `vulndb.Import` (verificación de firma + instalación atómica), tomando la `.sadb` indicada
- [ ] T008 [US2] FR-005: si la `.sadb` candidata es más vieja que la activa (comparar `VulnDBInfo`/manifest), advertir y no degradar salvo flag explícito, en `internal/vulndb/activate.go` o el comando
- [ ] T009 [US2] FR-011: registro auditable de cada instalación (`{from_version,to_version,result,rolled_back,at}`) en `internal/vulndb/activate.go`, escribiéndolo en el directorio de datos propio junto al manifiesto
- [X] T010 [US2] Exponer "actualizar base" en `scripts/menu.sh`
- [ ] T011 [P] [US2] Tests en `internal/vulndb/activate_test.go`: base más nueva instala atómica; firma inválida rechazada con rollback (reutiliza/extiende `TestImportAtomic`); base más vieja advierte sin degradar (SC-002/SC-003)

## Phase 5: User Story 3 — Antigüedad de la base en la flota (P1)

**Objetivo**: la vista de flota muestra versión/antigüedad de la base de cada equipo y marca los desactualizados.
**Test independiente**: con proyectos de varios equipos, listar versión/edad de base por equipo y marcar los que superan el umbral.

- [X] T012 [US3] Extender `HostRow` en `internal/fleet/fleet.go` con `db_version`, `db_generated_at`, `db_age_days`, `db_stale`, tomados del `VulnDBInfo` de cada proyecto
- [X] T013 [US3] Render de esas columnas en `internal/fleet/render.go` y `internal/fleet/templates`; marcar `db_stale` cuando `db_age_days > DB_MAX_AGE_DAYS` (FR-006)
- [X] T014 [P] [US3] Test en `internal/fleet/fleet_test.go`: la flota expone versión/edad de base por equipo e identifica los desactualizados contra el umbral tras un refresco (SC-004/SC-005)

## Phase 6: User Story 4 — La base fresca viaja en el zip (P2)

**Objetivo**: confirmar que el refresco deja el zip con base fresca firmada y que el servidor la activa al desplegar.
**Test independiente**: refrescar → `make package` → el zip trae la base fresca firmada; desplegar → base nueva activa.

- [ ] T015 [US4] Verificar/ajustar que `scripts/package.sh` empaqueta siempre la base fresca firmada y expone su versión en el paquete (FR-012)
- [ ] T016 [P] [US4] Test en `tests/package/`: el zip contiene `base/latest.sadb` firmada y su versión visible tras un refresco

## Phase 7: Polish & Cross-Cutting

- [ ] T017 [P] Docs: `README.md` y `docs/USO.md` — flujo de mantener la base al día (refresco regular → zip → activación), sin red en el análisis
- [ ] T018 `tests/nonet` verde: el análisis sigue sin red ni IA (sin regresión del Principio I/II) tras los cambios; además verificar que NO se introdujo escaneo activo nuevo (FR-009) ni cambió el origen de los comandos de corrección (FR-010, siguen de plantillas versionadas)
- [X] T019 `make lint` sin issues; `go test ./...` + `tests/package` + `internal/fleet` + `internal/vulndb` verdes
- [ ] T020 [P] i18n en `internal/i18n/es.yaml` para las etiquetas nuevas del menú y de la flota (versión/antigüedad de base)

## Dependencies

- **Setup/Foundational (T001-T003)** → historias.
- **US1 (refresco)** y **US2 (instalar)** son independientes; **US3 (flota)** solo lee datos existentes (`VulnDBInfo`), independiente.
- **US4** depende de US1 (que haya refresco) y del empaquetado existente.
- **Polish** al final.

## Parallel Execution Examples

- T003 (Makefile) en paralelo con T002 (menú) si se coordinan los nombres de objetivo.
- Tests: T006, T011, T014, T016 en paralelo (archivos distintos) tras su implementación.
- Polish: T017, T020 en paralelo.

## Implementation Strategy (MVP primero)

1. **MVP = US2 + US3**: instalar una base nueva de forma segura (ya casi existe) + ver la antigüedad en la flota. Da el valor central ("actualizar sin re-desplegar" + "saber a quién actualizar") con poco código.
2. **US1** (refresco regular) para alimentar el flujo.
3. **US4** (zip) es sobre todo validación del empaquetado existente.
4. **Polish** (docs, i18n, compuertas) al final.
