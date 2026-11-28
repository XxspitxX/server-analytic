# Quickstart: validación de la actualización de base

## Escenario 1 — Refrescar la base (FR-001)
- `make menu` → refrescar base (o `make db-build`). Esperado: `.sadb` con versión/fecha nuevas y firma válida.

## Escenario 2 — Instalar una base nueva, segura (FR-002/003/004)
- Instalar una `.sadb` más nueva firmada en un equipo de prueba. Esperado: activación atómica; el análisis siguiente usa la base nueva; sin re-desplegar binario; sin red en el análisis.
- Instalar una `.sadb` con firma inválida. Esperado: RECHAZO; la base anterior sigue activa (rollback).

## Escenario 3 — Antigüedad en la flota (FR-006)
- Con proyectos de varios equipos con distintas versiones de base: `make fleet`. Esperado: por equipo, versión/fecha/antigüedad de la base y marca de desactualizado contra el umbral.

## Escenario 4 — La base fresca viaja en el zip (FR-012)
- Refrescar base → `make package` → el zip contiene la base fresca firmada. Desplegar el zip en un equipo → la base nueva queda activa (firma verificada).

## Compuertas
- `tests/nonet` verde (cero red en el análisis).
- `tests/schema` valida los campos de flota aditivos (si se agregan al reporte de flota).
- Import atómico probado (reutiliza `TestImportAtomic`).
