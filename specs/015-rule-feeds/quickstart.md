# Quickstart: validación de fuentes de reglas configurables

## Escenario 1 — Refresco en un paso (FR-001/002, SC-001/002)
- `make menu` → "Update rules" (o `make db-refresh`). Esperado: base nueva firmada con las fuentes al día; si una fuente cae, las demás entran y se informa cuál falló.

## Escenario 2 — Listar fuentes (FR-003, SC-003)
- Listar fuentes (menú/objetivo). Esperado: cada fuente con nombre, aporte, habilitada? y última actualización.

## Escenario 3 — Habilitar/deshabilitar por configuración (FR-004/009, SC-003/006)
- Deshabilitar una fuente en la config; refrescar. Esperado: la base NO incluye lo de esa fuente; el reporte de build lo indica. Sin config → todas las fuentes (igual que hoy).

## Escenario 4 — Offline y firma (FR-006/007, SC-004)
- La base refrescada viaja en el zip; el servidor verifica firma y activa; el análisis sigue sin red (tests/nonet verde).

## Compuertas
- `tests/nonet` verde (análisis sin red/IA).
- `go test ./dbbuilder/...` (parseSources/config) verde.
- Default sin config = comportamiento actual (SC-006).
