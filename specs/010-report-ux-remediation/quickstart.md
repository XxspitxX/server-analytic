# Quickstart / Validation: Reporte usable y remediación más detallada (010)

Valida la feature de extremo a extremo. El reporte es estático, autocontenido y sin red; el análisis es
de solo lectura. Ejecutar en un equipo de prueba propio.

## Prerequisites

- `server-analytic` compilado (`make build`).
- Un reporte HTML generado con bastantes hallazgos (p. ej. `scan` en un contenedor sembrado, o el
  reporte real del equipo).

## Scenario 1 — Tablas paginadas (US2, FR-001, SC-001)

1. Abrir el `report.html` de un análisis con muchos hallazgos.
2. **Esperado**: las tablas/listas largas se muestran por páginas con controles anterior/siguiente e ir
   a página; se llega a cualquier acción en ≤ 2 interacciones, sin scroll interminable.

## Scenario 2 — Buscar / filtrar / ordenar (US2, FR-002, SC-002)

1. Buscar un término, filtrar por severidad/dominio/estado y ordenar por una columna.
2. **Esperado**: la vista responde en < 1 s, se repagina sobre el resultado y combina búsqueda+filtros;
   "sin resultados" se muestra con claridad.

## Scenario 3 — Legible sin JavaScript (FR-004, SC-006)

1. Desactivar JavaScript en el visor y abrir el mismo `report.html`.
2. **Esperado**: todo el contenido es visible (todas las filas y detalles, ambas secciones de malware);
   la paginación/filtros quedan inertes; nunca una página vacía.

## Scenario 4 — "Resolver" en Linux (US1, FR-005..FR-008, SC-003)

1. En un equipo Linux con el reporte de ese mismo host, pulsar "Resolver" **sin** el enlace registrado.
2. **Esperado**: el comando exacto se copia/muestra con feedback, y el reporte explica que el enlace no
   está disponible y cómo registrarlo (`./run.sh fix --register-link`). Nunca "no pasa nada".
3. Registrar el enlace, recargar y pulsar "Resolver".
4. **Esperado**: se abre una terminal con la vista previa de la solución (sesión paso a paso), sin
   aplicar nada.
5. Abrir el reporte de **otro** equipo y pulsar "Resolver".
6. **Esperado**: no intenta abrir nada; muestra el comando para el equipo correcto.

## Scenario 5 — Detalle por incidente y comandos específicos (US3, FR-009..FR-011, SC-004)

1. Expandir un hallazgo de severidad Media o superior.
2. **Esperado**: evidencia, riesgo, pasos, verificación y referencias en el mismo reporte; comandos
   concretos para el sistema detectado + comando de verificación.
3. Expandir un hallazgo con remediación genérica.
4. **Esperado**: se indica explícitamente "sin comando específico para este sistema; guía general".

## Scenario 6 — Malware por confianza (US4, FR-012..FR-015, SC-005)

1. Abrir un reporte con hallazgos de malware confirmados y heurísticos.
2. **Esperado**: dos secciones — "Malware confirmado" y "Posible / heurístico — revisar" — cada hallazgo
   con su nivel de confianza y motivo; los heurísticos no tienen tono de amenaza confirmada; ningún
   hallazgo desaparece de la detección.
3. Marcar uno como falso positivo desde la consola (spec 008) y re-analizar.
4. **Esperado**: pasa a Info, sale del plan y se mantiene así mientras el archivo no cambie.

## Gate checks (must stay green)

- `go test ./internal/report/... ./internal/desktop/...` — render, escape y "Resolver".
- Prueba de **escape** de datos del sistema analizado en los nodos interactivos nuevos (Principio VII).
- `go test -tags integration ./tests/nonet/` — el reporte y el análisis siguen sin red.
- `make lint` (incl. `outfscheck`) — escrituras solo en los dirs propios; análisis de solo lectura.
- Validación de esquema: `schemas/report.schema.json` sin cambios; los golden 1.5.0 siguen válidos.
