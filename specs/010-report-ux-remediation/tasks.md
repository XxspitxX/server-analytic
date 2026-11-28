---
description: "Task list for feature 010 — Reporte usable y remediación más detallada"
---

# Tasks: Reporte usable y remediación más detallada

**Input**: Design documents from `/specs/010-report-ux-remediation/`

**Prerequisites**: plan.md, spec.md, research.md, data-model.md, contracts/report-ui.md, contracts/resolve-action.md, quickstart.md

**Tests**: Included where they lock a measurable behavior or a constitution gate (escape/Principio VII,
legible-sin-JS, "Resolver" nunca falla en silencio). No es TDD exhaustivo por función.

**Organization**: Por user story (US1 P1, US2 P1, US3 P2, US4 P2), cada una implementable y verificable
de forma independiente.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: Puede ir en paralelo (archivo distinto, sin dependencias pendientes)
- **[Story]**: US1 / US2 / US3 / US4 (Setup, Foundational y Polish no llevan etiqueta)
- Rutas reales incluidas. **Sin cambio de esquema** (esquema 1.5.0 intacto).

## Guardarraíles (aplican a toda tarea)

- **Principio I** — el reporte es estático y autocontenido: JS/CSS **embebidos**, sin recursos externos
  ni red; `tests/nonet` verde.
- **Principio III** — análisis de solo lectura; "Resolver" abre la guía, **nunca aplica**; escrituras
  solo en dirs propios (`outfscheck` verde).
- **Principio VII** — datos del sistema analizado **siempre escapados** en la página; sin `innerHTML` de
  datos sin escapar.
- **Idioma** — todo el contenido y los mensajes en español.
- **SC-006** — el reporte DEBE verse completo **sin JavaScript** (todo el contenido en el DOM).

---

## Phase 1: Setup (Shared Infrastructure)

**Purpose**: Línea base verde antes de tocar el reporte.

- [X] T001 Ejecutar `make build` y `make lint` para confirmar línea base limpia; abrir `internal/report/templates/report.html.tmpl` y `internal/report/html.go` y anotar los puntos de inserción (script del plan `#fsev/#fdom/#fq`, botón `.fixbtn`, bloque `fixhint`, plantilla `ficha`).
- [X] T002 Ejecutar `go test ./internal/report/... ./internal/desktop/...` y las puertas (`go test -tags integration ./tests/nonet/`, `outfscheck`) y confirmar todo verde, para atribuir regresiones a esta feature.

---

## Phase 2: Foundational (Blocking Prerequisites)

**Purpose**: Señales de presentación en el modelo de vista (`BuildView`) y andamiaje de JS/CSS embebido
que varias historias reutilizan. Sin esquema nuevo.

**⚠️ CRITICAL**: Ninguna historia (Fase 3+) empieza hasta completar esta fase.

- [X] T003 En `internal/report/html.go` (o el constructor de la vista `BuildView`), derivar las señales de presentación **sin serializarlas**: `has_specific_command` (hay `Remediation.Steps[].Command` y `Remediation.Generic == false`), `generic_notice` (`Remediation.Generic == true`), y el grupo de confianza de malware `confirmed|heuristic` (`confirmed` si `MalwareIntel.Confidence ∈ {exact, signature}` o hay veredicto de acción; si no, `heuristic`; confianza desconocida ⇒ `heuristic`) (data-model.md).
- [X] T004 En `internal/report/html.go`, añadir las etiquetas en español que falten vía i18n (p. ej. encabezados "Malware confirmado" y "Posible / heurístico — revisar", aviso "sin comando específico para este sistema; guía general"); reutilizar `confLabel`/`i18n.T`.
- [X] T005 En `internal/report/templates/report.html.tmpl` (bloque `<style>` en `html.go`), añadir el CSS embebido base para paginación y controles de tabla (barra de paginación, botón de orden, estado "sin resultados"); sin recursos externos (Principio I).

**Checkpoint**: la vista expone grupo de confianza y señales de remediación; el CSS de paginación existe.

---

## Phase 3: User Story 1 - "Resolver" funciona en Linux (Priority: P1) 🎯 MVP

**Goal**: Pulsar "Resolver" SIEMPRE produce una acción visible: copia el comando (respaldo primario) y,
si el enlace está registrado en este equipo, abre la terminal guiada; nunca "no hace nada".

**Independent Test**: En Linux, pulsar "Resolver" sin enlace registrado → copia + aviso de cómo
registrar; con enlace → abre la terminal guiada; reporte de otro equipo → solo el comando correcto.

### Tests for User Story 1

- [X] T006 [P] [US1] En `internal/report/resolve_button_test.go`, afirmar que el render del botón "Resolver" incluye siempre `data-fix-command`, y `data-fix-link` solo en reportes main de Linux del propio host (via `fixLink`); y que el reporte de otro host no emite enlace (FR-008).
- [X] T007 [P] [US1] En `internal/desktop/open_test.go`/`register_test.go`, cubrir el diagnóstico del enlace: estado registrado vs no registrado se detecta y se reporta (FR-006).

### Implementation for User Story 1

- [X] T008 [US1] En `internal/report/templates/report.html.tmpl` (bloque `<script>` del botón `.fixbtn`), hacer que **copiar/mostrar el comando sea el resultado primario y siempre visible** con feedback (`opened|copied|other_host|link_unavailable`, data-model); mantener el intento de abrir el enlace solo cuando aplica. Nunca terminar sin acción (FR-005, FR-007, SC-003).
- [X] T009 [US1] En el mismo script y en el bloque `fixhint/fixreg/fixoff`, mejorar el mensaje cuando el manejador no está disponible: explicar en una línea que el enlace no está registrado y mostrar el comando a copiar y el comando de registro `./run.sh fix --register-link` (sin sudo) (FR-006).
- [X] T010 [US1] En `internal/desktop/register_linux.go` y `internal/desktop/open.go`/`terminal_linux.go`, asegurar que el registro del enlace quede asociado de forma fiable (`.desktop` + `mimeapps.list`) y añadir un **diagnóstico** del estado del enlace (p. ej. `fix --register-link --check` o salida que confirme registrado/no registrado) (FR-006, contracts/resolve-action.md). El registro sigue siendo acción explícita del operador (Principio III).
- [X] T011 [US1] Verificar que la validación de `FIX-ID` (6 hex mayúsculas) y `host_id` (64 hex) y la negativa ante host distinto siguen vigentes en la ruta de "Resolver" (constitución I); no abrir nada si el host no coincide (FR-008).

**Checkpoint**: en Linux, "Resolver" nunca queda sin respuesta; MVP.

---

## Phase 4: User Story 2 - Tablas paginadas e interactivas (Priority: P1)

**Goal**: Tablas y lista de hallazgos paginadas, con buscar/filtrar/ordenar y navegación rápida, sin
scroll interminable; legible sin JS.

**Independent Test**: Abrir un reporte grande → tablas por páginas; buscar/filtrar/ordenar responde
< 1 s; sin JS se ve todo.

### Tests for User Story 2

- [X] T012 [P] [US2] En `internal/report/*_test.go` (render/golden), afirmar que **todas** las filas y detalles están presentes en el HTML servido (base para legible-sin-JS, FR-004/SC-006) y que los controles de paginación se marcan con atributos/ids estables.

### Implementation for User Story 2

- [X] T013 [US2] En `internal/report/templates/report.html.tmpl`, añadir controles de paginación (anterior/siguiente, ir a página) a la lista de hallazgos del plan y a las tablas largas (dominios, vínculos de la ficha), renderizando todas las filas en el DOM (FR-001; contracts/report-ui.md).
- [X] T014 [US2] En el `<script>` embebido, implementar la paginación de lado del cliente reutilizando el patrón de filtro existente (`display:none`): página actual, tamaño por defecto (decenas de filas), recálculo al cambiar filtro/búsqueda/orden (FR-001; R1/R2).
- [X] T015 [US2] Ampliar el filtro existente (`#fsev/#fdom/#fq/#fmark`) a buscar + filtrar por severidad, dominio y **estado**, combinables, con mensaje "sin resultados" claro. "Estado" = el estado incremental del hallazgo cuando el reporte viene de `scan --update` (spec 009: abierto/resuelto/regresó/nuevo/sin verificar, leído de `Finding.Status`) y la marca del operador; si el reporte no trae estado incremental, el filtro de estado se limita a la marca (FR-002; contracts/report-ui.md).
- [X] T016 [US2] Añadir **orden por columna** al pulsar el encabezado (invertir al re-pulsar) en las tablas del reporte (FR-002).
- [X] T017 [US2] Añadir **navegación rápida** (índice/saltos a secciones y al plan) para llegar a cualquier acción en ≤ 2 interacciones (FR-003, SC-001).
- [X] T018 [US2] Asegurar que, sin JavaScript, el reporte se vea completo y los controles queden inertes (no página vacía) (FR-004, SC-006).

**Checkpoint**: el reporte es navegable a escala (miles de hallazgos) y legible sin JS.

---

## Phase 5: User Story 3 - Remediación detallada por incidente (Priority: P2)

**Goal**: Detalle ampliable por hallazgo con comandos específicos para el sistema detectado y
verificación; marcar explícitamente cuándo solo hay guía genérica.

**Independent Test**: Expandir un hallazgo Media+ → comandos concretos + verificación; un hallazgo con
remediación genérica → aviso explícito de "sin comando específico".

### Tests for User Story 3

- [X] T019 [P] [US3] En `internal/report/*_test.go`, afirmar que un hallazgo con `Remediation.Generic == true` renderiza el aviso explícito "sin comando específico para este sistema; guía general", y que uno Media+ con plantilla específica muestra comando + verificación (FR-010, FR-011).

### Implementation for User Story 3

- [X] T020 [US3] En `internal/report/templates/report.html.tmpl` (bloque `details`/`steps`), asegurar que el detalle por incidente muestre evidencia, riesgo, pasos ordenados, verificación (`Verification.Command`) y referencias dentro del reporte (FR-009).
- [X] T021 [US3] En la plantilla, usar la señal `generic_notice` (T003) para mostrar explícitamente cuándo la remediación es genérica, en vez de un texto genérico silencioso (FR-011).
- [X] T022 [US3] Verificar que los hallazgos de severidad Media o superior exponen al menos un comando específico y un comando de verificación cuando la plantilla existe; donde no exista, cae en el aviso de T021 (FR-010, SC-004).

**Checkpoint**: cada incidente da una solución detallada o indica con claridad que solo hay guía.

---

## Phase 6: User Story 4 - Malware por confianza (Priority: P2)

**Goal**: Hallazgos de malware agrupados en "confirmado" vs "heurístico/baja confianza", etiquetados por
confianza y motivo, sin tono alarmista y sin reducir detección.

**Independent Test**: Reporte con malware confirmado y heurístico → dos secciones claras; cada hallazgo
con confianza + motivo; nada desaparece; marcar falso positivo (consola) lo saca del foco.

### Tests for User Story 4

- [X] T023 [P] [US4] En `internal/report/*_test.go`, afirmar que los hallazgos de malware se renderizan en dos grupos (`confirmed`/`heuristic`) según T003, que cada uno muestra confianza + motivo, y que **ningún** hallazgo de malware se omite del reporte (FR-012, FR-013, FR-015).

### Implementation for User Story 4

- [X] T024 [US4] En `internal/report/templates/report.html.tmpl`, separar la presentación de malware en dos secciones — "Malware confirmado" y "Posible / heurístico — revisar" — usando el grupo de confianza de T003; etiquetar cada hallazgo con su confianza (`confLabel`) y motivo (`Matches[].Engine/Rule`, ruta, familia) (FR-012, FR-013).
- [X] T025 [US4] Asegurar que la sección heurística no use el tono/clase de amenaza confirmada (estilos diferenciados), sin ocultar ni eliminar nada (FR-013, FR-015).
- [X] T026 [US4] El reporte HTML es de solo lectura (Principio III): NO escribe marcas. En el reporte, **facilitar** el marcado de falso positivo de malware — identificar el hallazgo y ofrecer el comando/acceso directo para marcarlo en la consola o la CLI (spec 008). Confirmar que, una vez marcado por esa vía, el hallazgo pasa a Info, sale del plan y persiste mientras el archivo no cambie (FR-014; reutiliza `internal/marks`).

**Checkpoint**: el reporte de malware deja de verse alarmista por defecto, sin perder cobertura.

---

## Phase 7: Polish & Cross-Cutting Concerns

**Purpose**: Seguridad, puertas y validación de extremo a extremo.

- [X] T027 [P] Prueba de **escape** (Principio VII): afirmar que los datos del sistema analizado (rutas, cmdlines, nombres) se escapan en los nodos interactivos nuevos (paginación/detalle/malware), sin `innerHTML` de datos sin escapar.
- [X] T028 [P] Confirmar `go test -tags integration ./tests/nonet/` verde — el reporte no añade recursos externos ni red (Principio I).
- [X] T029 [P] Confirmar `make lint` (incl. `outfscheck`) verde — escrituras solo en dirs propios; análisis de solo lectura (Principio III).
- [X] T030 Validación de esquema: `schemas/report.schema.json` sin cambios y golden 1.5.0 siguen válidos (sin bump de esquema).
- [X] T031 En `tests/integration`, cubrir "Resolver" en Linux (contenedor con escritorio): sin enlace → copia + aviso; con enlace registrado → abre la terminal guiada; otro host → solo el comando (US1, SC-003).
- [X] T032 Ejecutar los 6 escenarios de `quickstart.md` de extremo a extremo y confirmar cada resultado esperado, incluido el chequeo de legible-sin-JavaScript (SC-006).

---

## Dependencies & Execution Order

### Phase Dependencies

- **Setup (F1)**: sin dependencias.
- **Foundational (F2)**: depende de Setup. **Bloquea todas las historias** (señales de vista + CSS base).
- **US1 (P1)**: tras Foundational. Es el MVP (la falla más grave) y es independiente.
- **US2 (P1)**: tras Foundational; toca la misma plantilla/script que US1 — secuenciar US1 → US2 si una
  sola persona, o coordinar en `report.html.tmpl`.
- **US3 (P2)**: tras Foundational; usa `generic_notice`/señales de T003.
- **US4 (P2)**: tras Foundational; usa el grupo de confianza de T003.
- **Polish (F7)**: tras las historias deseadas.

### User Story Dependencies

- US1 y US2 comparten `report.html.tmpl` (sección script/estilos) → coordinar o secuenciar.
- US3 y US4 dependen de las señales de presentación de T003 (Foundational), no entre sí.

### Parallel Opportunities

- Setup T001/T002 secuenciales.
- Foundational: T003→T004 (mismo `html.go`) secuenciales; T005 (CSS) puede ir en paralelo con T004.
- Tests por historia marcados `[P]` (archivos distintos): T006/T007 (US1), T012 (US2), T019 (US3), T023 (US4).
- Polish T027/T028/T029 `[P]`.
- US3 y US4 pueden avanzar en paralelo una vez hecho Foundational (archivos de plantilla distintos por
  sección), con cuidado en el mismo archivo `report.html.tmpl`.

---

## Parallel Example: tests de US1

```bash
# Lanzar juntos (archivos distintos):
Task: "Render del botón Resolver en internal/report/resolve_button_test.go"   # T006
Task: "Diagnóstico del enlace en internal/desktop/open_test.go"               # T007
```

---

## Implementation Strategy

### MVP First (User Story 1)

1. Fase 1 Setup (línea base verde).
2. Fase 2 Foundational (señales de vista + CSS) — bloquea todo.
3. Fase 3 US1 ("Resolver" nunca falla en silencio).
4. **STOP y VALIDAR**: quickstart Scenario 4 en Linux — copia + aviso sin enlace; abre terminal con
   enlace; otro host → comando correcto.
5. Enviar como MVP (arregla la queja más grave).

### Incremental Delivery

1. Setup + Foundational → andamiaje listo.
2. US1 → "Resolver" arreglado (MVP) → validar → enviar.
3. US2 → tablas paginadas e interactivas → validar → enviar.
4. US3 → remediación detallada → validar → enviar.
5. US4 → malware por confianza → validar → enviar.
6. Polish → escape, puertas, quickstart.

---

## Notes

- `[P]` = archivos distintos, sin dependencias.
- Toda la interacción es **JS/CSS embebido** (Principio I); el reporte debe verse completo **sin JS**.
- **Sin cambio de esquema**: no tocar `pkg/reportschema` ni `schemas/report.schema.json`.
- Commits solo cuando el operador lo pida.
