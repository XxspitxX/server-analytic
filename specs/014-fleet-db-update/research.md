# Research: Actualización de la base en servidores desplegados

Principio rector: reutilizar lo existente; no crear criptografía, canal de red ni escaneo activo.

## R1 — Instalación segura de una base nueva (FR-002/003/004)
- **Decisión**: reutilizar `internal/vulndb.Import` + `VerifySignature` (ya existen, spec 002): verifican la firma contra la llave pública confiable e instalan de forma atómica, con la base anterior intacta si falla.
- **Rationale**: ya está probado (`tests/vulndb`, `TestImportAtomic`); no reinventar.
- **Alternativas**: un instalador nuevo (rechazado: duplica criptografía probada).

## R2 — Distribución: por el zip (FR-012)
- **Decisión**: la base viaja en `dist/server-analytic-<versión>.zip` (ya incluye `base/latest.sadb` firmada). El `run.sh`/`db import` del paquete activa la base al desplegar. NO hay push/scp ni espejo de pull.
- **Rationale**: es el canal que el operador ya usa; evita cualquier red en el servidor (Principio I).
- **Alternativas**: push desde el build, espejo interno de pull (rechazados por decisión del usuario; además el pull añadiría red al servidor).

## R3 — Refresco regular de la base (FR-001)
- **Decisión**: reutilizar la etapa `stage_database` de `scripts/package.sh` / `make db-build` (reconstruye si la base tiene más de `DB_MAX_AGE_DAYS`). Exponer en `make menu` una opción "refrescar base" y permitir programarlo (cron/tarea del operador en la estación de build).
- **Rationale**: el refresco ya existe; solo falta exponerlo y hacerlo regular.
- **Alternativas**: un pipeline nuevo (rechazado).

## R4 — Antigüedad de la base por equipo (FR-006)
- **Decisión**: `VulnDBInfo` del reporte ya trae `Version`, `GeneratedAt`, `AgeDays`, `Stale`. Extender `internal/fleet` (`HostRow` + `render.go`) para mostrar esos datos por equipo y marcar los desactualizados contra un umbral (`DB_MAX_AGE_DAYS`).
- **Rationale**: los datos ya se calculan por host; solo falta consolidarlos en la vista de flota.
- **Alternativas**: un comando nuevo de inventario de bases (rechazado: la flota ya es el lugar natural).

## R5 — Registro auditable (FR-011)
- **Decisión**: cada instalación de base registra (versión origen/destino, resultado, rollback) en el directorio propio de datos, junto al manifiesto que `Import` ya escribe.
- **Rationale**: auditable sin salir del directorio propio (Principio III).
