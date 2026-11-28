# Research: Verificación de incidentes (012)

Sin incógnitas externas (offline, sin IA, sin fuentes nuevas — FR-015/FR-016). La investigación fija
qué ya existe, qué falta, y cómo cerrarlo reusando el código actual.

## R1 — Aplicabilidad de vulnerabilidades: ya resuelta, con un hueco de honestidad (FR-005..FR-008)

- **Hallazgo**: `internal/vulndb/match.go` ya verifica de verdad: busca registros por `(ecosistema,
  nombre)` exacto, parsea la versión con `osv-scalibr/semantic` y evalúa los rangos OSV
  (`introduced/fixed/last_affected`). Una versión **fuera del rango** no se reporta (FR-007 ✓); un
  nombre de otro ecosistema no coincide (FR-006 ✓).
- **Decisión (FR-008)**: hoy, si la versión **no se puede parsear/comparar**, `Match` devuelve `nil`
  (se descarta en silencio). Cambiar a emitir una señal de **"no verificable"** (con motivo) en vez de
  descartar, para no ocultar el caso. Nunca se afirma como vulnerable ni se da por resuelto.
- **Rationale**: FR-008 pide honestidad: "no verificable" es información, no silencio.
- **Alternativas**: seguir descartando (status quo) — rechazado: esconde incidentes; adivinar con
  comparación laxa — rechazado: genera falsos positivos (lo que queremos evitar).

## R2 — Disponibilidad de fix real: el dato existe; falta hacerlo explícito (FR-009..FR-011)

- **Hallazgo**: `pkg/reportschema/fixplan` ya agrupa en `pkg-unfixed` (acción **manual**, no un upgrade
  falso) los paquetes **sin versión corregida publicada**, y marca `ToVersionDev` cuando la corregida es
  de desarrollo. La versión corregida sale del aviso del **ecosistema correcto** (distro-apropiada).
- **Decisión**: añadir un estado **explícito** de disponibilidad del fix en la solución
  (`fix_availability`: `available | no_fix | dev_only | not_applicable`) derivado de lo anterior, y
  mostrarlo con honestidad ("sin corrección publicada todavía", "solo en una versión de desarrollo"),
  ofreciendo mitigación/vigilancia en vez de un comando inventado (FR-010).
- **Rationale**: el dato ya está; lo que falta es **decirlo claro** y no presentarlo como si hubiera fix.
- **Alternativas**: inferir versiones corregidas no publicadas — rechazado: sería adivinar; consultar
  repos en el servidor — rechazado por el operador (clarificación: solo fuentes ya integradas).

## R3 — Confianza + evidencia unificadas (FR-012..FR-014)

- **Decisión**: Introducir un campo **`confidence`** común a todos los hallazgos (malware y
  vulnerabilidades) con un vocabulario único: `confirmed | probable | suspected | unverifiable`, y una
  **evidencia** estructurada (señal, fuente, fuerza). Para malware se deriva de `MalwareIntel`
  (`exact/signature` → confirmed; `heuristic` solo → suspected; varias señales → probable/confirmed).
  Para vulnerabilidades se deriva de la verificación: versión en rango con fix del ecosistema →
  confirmed/probable; no comparable → unverifiable.
- **Rationale**: FR-013 exige **consistencia** entre tipos; hoy malware tiene confianza y las vulns no.
  Un vocabulario único hace el reporte legible y honesto.
- **Alternativas**: confianzas distintas por tipo — rechazado: inconsistente y confuso; reusar solo la
  severidad — rechazado: severidad ≠ confianza (un CVE crítico puede ser no verificable).

## R4 — Corroboración de malware; heurístico nunca "confirmado" (FR-001..FR-004)

- **Hallazgo**: `MalwareIntel` ya trae `Confidence` y `Matches[].Engine` (hash/yara/heuristic). La 010
  ya separa confirmado vs heurístico en el reporte.
- **Decisión**: Reglas de corroboración deterministas: hash en lista conocida **o** firma → `confirmed`;
  varias señales sobre el mismo objeto suben la confianza y la evidencia las lista; **solo heurística**
  → `suspected` como máximo (FR-004: sin hash/firma nunca `confirmed`). Los `suspected` no inflan el
  conteo de amenazas confirmadas (FR-003).
- **Rationale**: FR-001–FR-004; reusa las señales existentes, sin ejecutar nada.
- **Alternativas**: sandbox/ejecución para confirmar — **rechazado** (Principio III; fuera de alcance);
  bajar la detección — rechazado: no se reduce cobertura, cambia la presentación/confianza.

## R5 — Esquema aditivo (1.6.0 → 1.7.0)

- **Decisión**: aditivo: `confidence` + `evidence` por hallazgo y `fix_availability` en la solución.
  Lectores 1.6.0 ignoran lo desconocido. `tests/schema` cubre lo nuevo; los golden 1.6.0 siguen válidos.
- **Rationale**: Principio VI (consolidación de flota intacta); mínimo contrato nuevo.
- **Alternativas**: meter todo en `evidence` sin tipar — rechazado: FR-013 pide un campo de confianza
  consistente y consultable, no texto suelto.

## R6 — Medir falsos positivos (SC-006)

- **Decisión**: un conjunto de **fixtures etiquetados** (verdaderos/falsos de malware y de vulnerabilidad)
  para medir que la verificación reduce falsos positivos frente al comportamiento actual, de forma
  reproducible.
- **Rationale**: SC-006 exige una reducción medible, no una afirmación.
- **Alternativas**: medir en producción — rechazado: no reproducible ni en el presupuesto de pruebas.

## R7 — Sin IA, sin red, sin fuentes nuevas

- **Decisión**: toda la verificación es por reglas y datos ya presentes en la `.sadb`. Se mantiene la
  prueba "corre sin IA" (011) y `tests/nonet`. No se agregan fuentes (FR-016).
- **Rationale**: no-negociables de la constitución y la decisión del operador.
- **Alternativas**: ninguna.
