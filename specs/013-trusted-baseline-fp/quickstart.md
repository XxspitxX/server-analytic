# Quickstart: validación de reducción de falsos positivos y ruido

Escenarios ejecutables que prueban la feature de punta a punta.

## Prerrequisitos
- `make build`; base de prueba (`vulndbtest`) y fixtures etiquetadas (ver tests/integration).

## Escenario 1 — Consolidación (FR-014, SC-007)
- Inventario con el mismo paquete vulnerable en N rutas (incluido Go `stdlib` en muchos binarios).
- Correr análisis; **esperado**: un hallazgo por vuln+paquete+versión con `affected_count = N`; el total de hallazgos baja drásticamente.

## Escenario 2 — Exclusiones de dev/herramientas (FR-015, SC-008)
- Árbol con `~/.claude/file-history/*` (texto tipo reverse shell), `testdata/`, `Android/Sdk/`.
- Correr heurísticas de malware; **esperado**: 0 hallazgos desde esos directorios; una muestra desplegada fuera sí se detecta.

## Escenario 3 — Baseline de confianza Windows (FR-003, US1)
- Proceso `C:\Windows\System32\svchost.exe` firmado por Microsoft (fixture/VM Windows).
- **Esperado**: sin hallazgo de malware; un binario homónimo sin firma válida sí se evalúa.

## Escenario 4 — Incremental por defecto (FR-016, SC-009)
- Dos análisis seguidos por el menú (sin flags) con un arreglo en medio.
- **Esperado**: el hallazgo resuelto no reaparece; el plan muestra solo abierto + regresiones. `--fresh` fuerza desde cero.

## Escenario 5 — Auto-exclusión + build limpio (FR-017/FR-018, SC-010)
- Equipo con `server-analytic` presente.
- **Esperado**: 0 hallazgos sobre sus propios archivos/deps. Correr el build: la verificación de vulnerabilidades termina sin alertas (Go/deps al día).

## Compuertas
- `tests/nonet` verde (cero red / sin IA en el escáner).
- `tests/schema` valida 1.8.0 (campos aditivos) y que 1.7.0 sigue válido.
- `make lint` sin issues.
