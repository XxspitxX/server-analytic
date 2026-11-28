# Contract: report schema delta 1.6.0 → 1.7.0 (012)

**Aditivo.** Lectores 1.6.0 ignoran lo desconocido; la consolidación de flota (Principio VI) no cambia.

## En cada finding (aditivo)

- `confidence`: enum `confirmed | probable | suspected | unverifiable`. Vocabulario único para malware y
  vulnerabilidades (FR-012/FR-013).
- `evidence_signals`: array opcional de objetos, cada uno:
  - `kind`: string (p. ej. `malware_hash`, `yara`, `heuristic`, `version_in_range`, `advisory`, `kev`)
  - `source`: string (origen del dato)
  - `strength`: enum `strong | weak`

## En cada fix (aditivo)

- `fix_availability`: enum `available | no_fix | no_fix_data | dev_only | not_applicable`
  (FR-009..FR-011). `no_fix` = el aviso afirma que no hay corrección; `no_fix_data` = el aviso no trae el
  dato (no se pudo determinar; baja la confianza). Deriva de `to_version`/`to_version_dev` y del grupo
  `pkg-unfixed` ya existentes; no reemplaza esos campos.

## Versionado

- `schema_version` pasa a `1.7.0`.
- `schemas/report.schema.json`: añadir los enums `confidence`, `evidence_signals` (en finding) y
  `fix_availability` (en fix); `required` existentes sin cambios.
- `tests/schema`: cobertura de los enums nuevos; los golden 1.6.0 siguen válidos.

## Compatibilidad

- Un lector 1.6.0 que abra un reporte 1.7.0 ve todos los campos previos e ignora los nuevos.
- La confianza/evidencia son deterministas (mismas entradas ⇒ misma confianza), sin IA (FR-015).
