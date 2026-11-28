# Data Model: Reducción de falsos positivos y ruido

Todos los campos del reporte son **aditivos** sobre el esquema 1.7.0 (bump menor → 1.8.0).

## Entidades

### TrustBaselineEntry (nuevo, `internal/trustbaseline`)
Componente legítimo del SO reconocible offline.
- `os` / `platform` — plataforma a la que aplica (windows, linux, darwin).
- `publisher` — publisher esperado de la firma (p. ej. "Microsoft Windows").
- `canonical_paths` — ruta(s) canónica(s) esperada(s).
- `known_good_hashes` — hash(es) conocidos-buenos (opcional, complementa la firma).
- `baseline_version` — versión del baseline que la introdujo.
- `evidence` — por qué es de confianza (firma válida / catálogo autoritativo).
- **Reglas**: una entrada solo se usa para suprimir si, en el equipo, la firma es válida del `publisher` esperado **y** la ruta coincide con `canonical_paths` (y/o el hash está en `known_good_hashes`).

### ExclusionList (nuevo, versionado, horneado en build)
Directorios/identidades excluidos de detectores propensos a FP.
- `dir_patterns` — patrones de directorio (historial/snapshots, VCS, cachés, SDKs).
- `self_identity` — identidad del propio binario/módulo (auto-exclusión, FR-017).
- `version` — versión de la lista.
- **Reglas**: solo afecta a heurísticas de malware y a dependencias de código no desplegado; nunca a binarios desplegados fuera de estos directorios.

### ConsolidatedFinding (extensión de `rs.Finding`)
Una vulnerabilidad para un paquete+versión con todas las ubicaciones.
- `affected_locations[]` — lista de rutas/binarios afectados (evidencia).
- `affected_count` — número de ubicaciones (para el resumen).
- **Reglas**: los contadores del resumen cuentan la vulnerabilidad **una vez**; `affected_count` es informativo, no suma al conteo de severidad.

### TrustSignal (extensión de `evidence_signals`, spec 012)
Señal de confianza que justificó una supresión.
- `kind` — p. ej. `signature_valid`, `baseline_match`, `known_good_hash`, `excluded_dir`, `self_component`.
- `source` — `authenticode`, `trust-baseline`, `exclusion-list`.
- `strength` — `strong` (firma/catálogo) / `weak`.

### FalsePositiveMark (ya existe, Principio IV) — se endurece
- Persistencia correcta entre análisis en todas las plataformas (FR-011).
- `exportable` — puede exportarse como **candidata** al baseline del build (FR-012), nunca como confianza automática.

## Campos aditivos del reporte (schema 1.8.0)
- `finding.affected_locations` (array, opcional), `finding.affected_count` (int, opcional) — consolidación.
- `finding.suppressed` (bool) + `finding.suppression_evidence` (TrustSignal[]) — para hallazgos que el baseline/exclusión evitó mostrar como amenaza (auditable; pueden omitirse del plan pero quedar en un apéndice "suprimidos con evidencia").
- `report.exclusions_applied` (array) — qué directorios/identidades se excluyeron y por qué.
- `report.trust_baseline_version` — versión del baseline usado.
