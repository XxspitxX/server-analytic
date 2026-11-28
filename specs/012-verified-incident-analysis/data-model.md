# Data Model: Verificación de incidentes (012)

Aditivo sobre `pkg/reportschema` (SchemaVersion **1.6.0 → 1.7.0**). Lectores 1.6.0 ignoran lo
desconocido. Nada se consulta por red; todo se deriva de datos ya presentes en la `.sadb` y en el
análisis (sin IA).

## Entidad: Confianza del hallazgo (aditivo en cada Finding)

Vocabulario **único** para malware y vulnerabilidades (FR-012/FR-013).

| Campo | Tipo | Valores / Notas |
|---|---|---|
| confidence | string | `confirmed` \| `probable` \| `suspected` \| `unverifiable` (FR-012) |
| evidence_signals | Signal[] | las señales que respaldan el incidente (aditivo; opcional) |

Donde cada **Signal**:

| Campo | Tipo | Notas |
|---|---|---|
| kind | string | p. ej. `malware_hash`, `yara`, `heuristic`, `version_in_range`, `advisory`, `kev` |
| source | string | fuente del dato (lista de malware, regla YARA, OSV, aviso de distro, MSRC) |
| strength | string | `strong` \| `weak` (hash/firma/rango = strong; heurística sola = weak) |

Reglas (deterministas, sin IA):
- **Malware**: `exact`/`signature`, o ≥2 señales fuertes → `confirmed`; una señal fuerte + débiles →
  `probable`; **solo heurística** → `suspected` (FR-004: sin hash/firma NUNCA `confirmed`).
- **Vulnerabilidad**: versión **dentro de un rango cerrado** `[introduced, fixed)` (o versión explícita
  afectada) del componente/ecosistema correcto → `confirmed`; rango **abierto** (solo `introduced`, sin
  `fixed`/`last_affected`) o comparación cerca del límite → `probable`; versión **no comparable** →
  `unverifiable` (FR-008); fuera de rango → no es hallazgo (no se emite).
- `suspected` y `unverifiable` NO cuentan como amenazas/vulnerabilidades confirmadas en los resúmenes
  (FR-003/FR-008); los `unverifiable` son informativos y de baja prioridad, no inflan conteos.

## Entidad: Disponibilidad de fix (aditivo en cada Fix)

Deriva de datos ya existentes (`ToVersion`, `ToVersionDev`, `pkg-unfixed`).

| Campo | Tipo | Valores |
|---|---|---|
| fix_availability | string | `available` (versión corregida publicada y utilizable) \| `no_fix` (el aviso afirma que no hay corrección) \| `no_fix_data` (el aviso no trae el dato de corrección: la herramienta no pudo determinarlo — posible hueco de datos) \| `dev_only` (solo pre-release/desarrollo) \| `not_applicable` (corregida solo en otra plataforma) |

Reglas:
- `available` ⇒ la solución recomienda esa versión real (FR-009).
- `no_fix`/`dev_only`/`not_applicable` ⇒ el hallazgo lo dice con honestidad y ofrece mitigación o
  vigilancia, **sin** comando de actualización inventado (FR-010/FR-011).
- `no_fix_data` ⇒ NO afirmar "no hay fix": decir que **no se pudo determinar** si existe corrección
  (dato ausente en la base) y **bajar la confianza** del hallazgo; ofrecer vigilancia (FR-010).
- La versión corregida proviene del aviso del **ecosistema/distro detectado** (distro-apropiada).

## Entidad: Aplicabilidad de vulnerabilidad (comportamiento de `Match`, sin campo nuevo)

| Entrada | Veredicto |
|---|---|
| versión instalada dentro del rango afectado, mismo componente/ecosistema | aplica → se emite el hallazgo (FR-005/FR-006) |
| versión ya corregida o fuera del rango | no aplica → no se emite (FR-007) |
| versión no parseable/comparable | no verificable → se emite con `confidence = unverifiable` (FR-008) |

## Relaciones

- Cada **Finding** gana `confidence` + `evidence_signals` (malware y vuln usan el mismo vocabulario).
- Cada **Fix** gana `fix_availability`, derivado de la verificación de la versión corregida.
- La **confianza de una vulnerabilidad** se deriva del veredicto de aplicabilidad de `Match`.

## Validación

- `confidence` ∈ el conjunto cerrado; `fix_availability` ∈ su conjunto cerrado; `schemas/report.schema.json`
  los valida (enums aditivos). Golden 1.6.0 siguen válidos.
- Un Finding de malware sin señal fuerte (hash/firma) NUNCA tiene `confidence = confirmed`.
- Un Fix con `fix_availability != available` NO lleva un comando de actualización presentado como válido.
