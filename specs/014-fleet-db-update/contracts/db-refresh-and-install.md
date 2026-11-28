# Contrato: refresco e instalación de la base

## Refrescar la base (build, FR-001) — `make menu` / `make db-build`
- Entrada: estación con internet, llave de firma.
- Proceso: reconstruir `.sadb` si está vieja (reutiliza `stage_database`), firmar, versionar.
- Salida: `.sadb` fresca, firmada y versionada, lista para el zip. Si no hay cambios, informa "al día".
- Programable: el operador puede correrlo regularmente (cron/tarea en el build).

## Instalar una base nueva en un equipo (FR-002/003/004) — reutiliza `vulndb.Import`
- Entrada: `.sadb` candidata + llave pública confiable.
- Proceso: verificar firma → si inválida, RECHAZAR (base anterior intacta). Si válida, instalar ATÓMICAMENTE.
- Más vieja que la activa → advertir, no degradar salvo acción explícita (FR-005).
- Salida: base activa nueva (o anterior si falló) + registro auditable (FR-011).
- Garantía: el binario NO se re-despliega; el análisis NO abre red.

## Distribución (FR-012)
- La base viaja en el zip de `make package`; no hay canal nuevo. El servidor activa al desplegar el zip.
