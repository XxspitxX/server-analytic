# Data Model: Análisis y detección de vulnerabilidades más profundos (011)

Aditivo sobre `pkg/reportschema` (SchemaVersion **1.5.0 → 1.6.0**). Un bloque nuevo (`attack_paths`);
el resto son hallazgos nuevos (en dominios existentes) y contexto en la evidencia. Lectores 1.5.0
ignoran lo desconocido.

## Entidad: Contexto de exposición (en la evidencia del hallazgo de servicio)

Enriquece los hallazgos del detector `ports`. No es un campo obligatorio nuevo: va en `evidence`.

| Clave (evidence) | Tipo | Notas |
|---|---|---|
| bind_interface | string | loopback / all / IP concreta (US1) |
| externally_reachable | bool | si está expuesto fuera del equipo |
| service_version | string | versión observada por inventario/archivos (no por red) |
| firewall_state | string | estado del filtrado local que afecta la exposición |

Reglas: la prioridad del hallazgo (campo existente `priority_score`/`priority_band`) sube con exposición
real y baja en loopback (FR-003). `service_version` nunca se obtiene sondeando el servicio (Principio I).

## Entidad: Hallazgo de acceso débil (nuevos IDs en dominios existentes)

Cuentas/credenciales/secretos/config insegura detectados por lectura. Usan la estructura estándar de
`Finding` (sin campos nuevos): `fingerprint`, `rule_id` (`SA-ACCT-*`, `SA-HARD-*`, `SA-FS-SEC-*`),
`severity`, `evidence`, `remediation`, `verification`, `references`.

Reglas: los secretos en `evidence` van enmascarados (ruta, tipo, fragmento), nunca el valor (FR-006).
Nunca hay evidencia de un intento de login (no existe tal intento, FR-005).

## Entidad: Camino de ataque (bloque nuevo `attack_paths`, aditivo)

Combinación nombrada de hallazgos que forma un riesgo encadenado (US3).

| Campo | Tipo | Notas |
|---|---|---|
| id | string | ID estable de la regla de camino (`SA-PATH-NNN`) |
| title | string | nombre del camino (p. ej. "Entrada por servicio expuesto vulnerable") |
| severity | string | severidad del camino = **la máxima de sus hallazgos miembros** (`max(finding.severity)`); una regla PUEDE subirla explícitamente, nunca bajarla |
| why | string | explicación en español de por qué estos hallazgos forman un camino |
| finding_fingerprints | string[] | los hallazgos (por fingerprint) que componen el camino |
| conditions_met | bool | siempre true al emitirse: todas las condiciones presentes (FR-008) |

Reglas de validación:
- Un `attack_path` SOLO se emite si TODAS sus condiciones están presentes en el análisis (FR-008); no
  hay caminos especulativos.
- Cada `finding_fingerprint` DEBE existir en `findings`.
- La correlación es determinista (mismas entradas ⇒ mismos caminos); sin IA (FR-015).
- Los caminos influyen en el orden del plan de acción (FR-009), poniendo primero el riesgo encadenado.

## Entidad: Clase de vulnerabilidad nueva (detector/checks, no esquema)

TLS/cert, config de servidor web, app/CMS desactualizado, contenedor. Cada una es un conjunto de
comprobaciones de solo lectura dentro de `hardening`/`appdeps`, con sus `rule_id` y packs de
remediación. No cambia el esquema: produce `Finding` estándar.

## Relaciones

- Un **Camino de ataque** referencia varios **Finding** por fingerprint; no los duplica.
- El **Contexto de exposición** vive dentro de la evidencia de un **Finding** de servicio.
- Las **clases nuevas** son más **Finding** en los dominios existentes.

## Versión de esquema

- `SchemaVersion` → **1.6.0**. `schemas/report.schema.json`: añadir `attack_paths` (array del objeto de
  arriba) como propiedad de nivel superior opcional; los campos de exposición viven en `evidence`
  (ya libre). `tests/schema` añade cobertura del bloque nuevo; los golden 1.5.0 siguen válidos.
