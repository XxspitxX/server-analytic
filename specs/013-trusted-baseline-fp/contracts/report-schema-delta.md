# Delta de esquema del reporte (1.7.0 → 1.8.0, aditivo)

Nuevos campos OPCIONALES (no rompen lectores 1.7.0):
- `finding.affected_locations`: string[] — ubicaciones consolidadas (FR-014).
- `finding.affected_count`: integer — número de ubicaciones.
- `finding.suppressed`: boolean — el baseline/exclusión evitó mostrarlo como amenaza.
- `finding.suppression_evidence`: TrustSignal[] — por qué se suprimió (auditable, FR-005).
- `report.exclusions_applied`: object[] — { pattern, reason, count }.
- `report.trust_baseline_version`: string — versión del baseline usado.

TrustSignal = { kind, source, strength } (mismo shape que `evidence_signals` de spec 012).

Reglas de validación añadidas en `schemas/report.schema.json` y en `tests/schema`:
- `affected_count` ≥ 1 cuando `affected_locations` está presente.
- `suppression_evidence` requerido cuando `suppressed = true`.
- `schema_version` pasa a "1.8.0".
