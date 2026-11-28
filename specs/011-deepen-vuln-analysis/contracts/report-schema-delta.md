# Contract: report schema delta 1.5.0 → 1.6.0 (011)

**Aditivo.** Lectores 1.5.0 ignoran lo desconocido; la consolidación de flota (Principio VI) no cambia.

## Nuevo bloque de nivel superior: `attack_paths`

- `attack_paths`: array de objetos de camino de ataque (US3), cada uno:
  - `id`: string, patrón `^SA-PATH-[0-9]{3}$`
  - `title`: string
  - `severity`: enum de severidad existente (`critical|high|medium|low|info`)
  - `why`: string (explicación en español)
  - `finding_fingerprints`: array de strings (cada uno debe existir en `findings`)
  - `conditions_met`: boolean (siempre true al emitirse)
- Opcional y vacío por defecto: un reporte sin caminos no incluye el bloque o lo deja como `[]`.

## Contexto de exposición (sin cambio de esquema)

- Va en `evidence` del hallazgo de servicio (objeto ya libre): `bind_interface`, `externally_reachable`,
  `service_version`, `firewall_state`. No se añaden campos obligatorios al `Finding`.

## Versionado

- `schema_version` pasa a `1.6.0`.
- `schemas/report.schema.json`: añadir la definición de `attack_paths` como propiedad de nivel superior
  opcional; `required` existentes sin cambios.
- `tests/schema`: añadir cobertura del bloque `attack_paths` (ids válidos, enum de severidad, fingerprints
  presentes) y confirmar que los golden 1.5.0 siguen válidos.

## Compatibilidad

- Un lector 1.5.0 que abra un reporte 1.6.0 ve todos los campos previos e ignora `attack_paths`.
- La correlación es determinista; el mismo análisis produce los mismos caminos (sin IA, FR-015).
