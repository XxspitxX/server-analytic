# Contrato: antigüedad de la base en la flota (FR-006)

## Vista de flota (`make fleet` / `internal/fleet`)
- Entrada: los reportes/proyectos de varios equipos (cada uno con su `VulnDBInfo`).
- Salida por equipo: `db_version`, `db_generated_at`, `db_age_days`, `db_stale`.
- Marca desactualizados: `db_age_days > umbral` (por defecto `DB_MAX_AGE_DAYS`).
- No requiere red: lee los proyectos ya recolectados (igual que la consolidación de flota actual).
