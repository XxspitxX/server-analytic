# Contrato: baseline de confianza, exclusiones y consolidación

## Verificación de confianza (consumo offline, `internal/trustbaseline`)
- Entrada: componente/proceso (nombre, ruta, hash si disponible), plataforma.
- Proceso: 1) buscar en el baseline por nombre/ruta; 2) verificar firma con `internal/inspect.SystemSignature` (offline); 3) decidir.
- Salida (determinista):
  - `trusted` (firma válida + publisher esperado + ruta canónica) → suprimir hallazgo de malware, adjuntar TrustSignal.
  - `partial` (coincide por nombre pero firma inválida/ruta anómala/hash desconocido) → NO suprimir; opcional señal de riesgo "coincide con baseline pero firma no valida".
  - `unknown` → sin efecto (se evalúa normal).
  - `not-evaluable` (plataforma sin soporte de firma) → "no evaluado" con motivo, sin suprimir (FR-013).

## Exclusiones (walk de detectores propensos a FP)
- Antes de analizar una ruta, los detectores de malware (heurísticas) y de dependencias de código no desplegado consultan la ExclusionList.
- Match de `dir_patterns` o `self_identity` → se omite y se registra en `report.exclusions_applied`.
- Garantía: un binario desplegado fuera de los patrones NO se excluye.

## Consolidación (`internal/report/aggregate.go`)
- Agrupar hallazgos por clave (`vuln_id` + `package` + `version`); emitir uno con `affected_locations[]` y `affected_count`.
- Go `stdlib`/toolchain: clave por versión de Go.
- Los contadores del resumen y del exit code cuentan la vulnerabilidad una vez.

## Curación en el build (`dbbuilder/trustcurate`, NO en el escáner)
- Entrada: catálogos autoritativos + (opcional) propuestas de IA + candidatas exportadas por operadores.
- Regla dura: una entrada entra al baseline SOLO si pasa verificación determinista (firma/catálogo). La IA nunca es la única base.
- Salida: baseline versionado y reproducible (mismos insumos → mismo hash).
