# Contrato: refrescar y listar desde make menu (US1)

## Refrescar reglas (FR-001/002) — make menu / make db-refresh
- Un paso: reconstruye la base con las fuentes **habilitadas** al día, firmada y versionada.
- Resiliente: una fuente caída no aborta; el resultado indica cuál falló (comportamiento actual del build).

## Listar fuentes — make menu / make (objetivo de listado)
- Muestra las fuentes y su última actualización, para que el operador sepa qué entra y qué tan al día está.

## Distribución (FR-007)
- La base resultante viaja en el zip (spec 014); el servidor verifica firma e instala atómico. El análisis no abre red.
