# Data Model: Actualización de la base en servidores desplegados

Reutiliza entidades existentes; cambios aditivos.

## Entidades (existentes, reutilizadas)
- **VulnDBInfo** (`pkg/reportschema`): `Version`, `GeneratedAt`, `AgeDays`, `Stale`, `Sources`. YA existe en cada reporte: es la fuente de la antigüedad por equipo (FR-006).
- **Manifest de la base** (`internal/vulndb`): versión/fecha/firma de la `.sadb`; lo verifica `Import`.

## Extensiones (aditivas)
- **HostRow** (`internal/fleet`): agregar `db_version`, `db_generated_at`, `db_age_days`, `db_stale` (tomados del `VulnDBInfo` de cada host) para la vista de flota (FR-006).
- **Registro de actualización** (nuevo, en el directorio de datos propio): `{from_version, to_version, result, rolled_back, at}` por instalación (FR-011).

## Reglas
- Una base solo se activa si su firma valida (FR-003/FR-008).
- Instalar una base con `Version`/`GeneratedAt` más viejos que la activa se advierte y no degrada salvo acción explícita (FR-005).
- La vista de flota marca `db_stale` cuando `db_age_days > umbral` (por defecto `DB_MAX_AGE_DAYS`).
