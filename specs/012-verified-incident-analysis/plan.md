# Implementation Plan: Verificación de incidentes — soluciones reales, no adivinadas

**Branch**: `012-verified-incident-analysis` · **Spec**: [spec.md](./spec.md) · **Date**: 2026-11-26

## Summary

Cerrar los huecos de **honestidad** del análisis, no reinventarlo: hoy la herramienta **no adivina** —
`vulndb.Match` ya compara la versión instalada contra los rangos OSV con comparación **semántica** y por
`(ecosistema, nombre)` exacto (FR-005/FR-006/FR-007 ya resueltos), ya agrupa los paquetes **sin fix
publicado** (`pkg-unfixed`, acción manual) y marca las versiones **dev/pre-release** (`ToVersionDev`).
Los faltantes son: (1) **FR-008** — una versión **no comparable** hoy se descarta en silencio; debe
reportarse como **no verificable**; (2) **FR-012–FR-014** — falta un modelo de **confianza + evidencia
consistente** entre malware (que ya tiene `Confidence`) y vulnerabilidades (que no); (3) **FR-001–FR-004**
— reforzar la corroboración de malware (hash + YARA + señales suben la confianza; sin hash/firma nunca
"confirmado"); (4) **FR-009–FR-011** — hacer **explícita y honesta** la señal "no hay fix real / solo
dev" (el dato ya existe). Todo **offline, de solo lectura y sin IA** en el servidor; el enriquecimiento
(versiones corregidas, avisos de distro, hashes) ya viene en la `.sadb` firmada. Esquema **aditivo
1.6.0 → 1.7.0**.

## Technical Context

- **Language/Version**: Go (binario único, sin IA — Principios I/II). Sin nuevas dependencias de runtime.
- **Building blocks (reused)**:
  - `internal/vulndb/match.go` — ya hace la verificación de aplicabilidad (semántica + rangos + ecosistema
    exacto) y devuelve `FixedVersion`. Punto de FR-008 (no comparable → señal, no silencio).
  - `pkg/reportschema/fixplan/fixplan.go` — `unfixedKey` (sin fix → manual), `ToVersionDev`, `ToVersion`.
    Punto de FR-009/FR-010/FR-011 (hacer explícita la disponibilidad del fix).
  - `pkg/reportschema` `MalwareIntel.Confidence` (`exact|signature|heuristic`), `Matches[].Engine`,
    `FalsePositive`. Base de FR-001–FR-004; la 010 ya separa confirmado vs heurístico.
  - `internal/detectors/malware` + `internal/malintel` — corroboración de señales de malware.
  - `internal/findings` — ensamblado del hallazgo; punto para el **modelo unificado de confianza/
    evidencia**.
  - `internal/report` (html.go + plantilla) — superficie consistente de confianza/evidencia y "sin fix".
- **Storage**: ninguno nuevo. La base `.sadb` ya trae los datos (OSV con fixed, avisos de distro, MSRC,
  hashes de malware). No se agregan fuentes (FR-016).
- **Schema**: `SchemaVersion` **1.6.0 → 1.7.0** (aditivo): un campo **`confidence`** común por hallazgo
  (confirmado/probable/sospechoso/no verificable) con su **`evidence`/señales**, y un estado
  **`fix_availability`** explícito en la solución (disponible/sin fix/solo dev/no utilizable). Lectores
  1.6.0 ignoran lo desconocido; `schemas/report.schema.json` aditivo.
- **Testing**: pruebas unitarias con fixtures etiquetados (verdaderos/falsos) para medir falsos positivos
  (SC-006); pruebas de `Match` (en rango / fuera / no comparable / otro ecosistema); pruebas de fix
  availability (con fix / sin fix / dev). Puertas `tests/nonet`, `outfscheck`, `tests/schema` verdes;
  prueba "corre sin IA" (de la 011) se mantiene.
- **Target platform**: los 200 servidores, offline, sin IA; Linux/Windows/macOS.
- **Project type**: herramienta CLI de un solo proyecto (Opción 1).
- **Performance goals**: mantener el presupuesto del análisis (la verificación es sobre datos ya
  cargados; coste marginal).
- **Constraints**: offline, solo lectura, sin IA y sin red en el análisis (Principios I/III; FR-015);
  soluciones solo de plantillas versionadas (Principio III; FR-017); sin ejecutar/sandbox archivos
  (fuera de alcance); español.
- **Scale/scope**: miles de hallazgos por equipo; el modelo de confianza/evidencia debe ser compacto.

## Constitution Check

| Principio | Puerta | Estado |
|---|---|---|
| I — 100 % local, cero remoto (NO NEGOCIABLE) | Toda verificación usa la `.sadb` ya presente; sin red en el análisis | **PASS** — `tests/nonet` verde; FR-015 |
| III — Solo lectura (NO NEGOCIABLE) | Sin ejecutar ni sandboxear archivos para "confirmar"; confirmación por señales estáticas | **PASS** — ejecución fuera de alcance |
| II — Binario único, sin IA | Sin deps nuevas; confianza/verificación por reglas y datos, **sin IA** | **PASS** — prueba "corre sin IA" (011) se mantiene |
| IV — Remediación accionable | "Sin fix real" se dice con honestidad + mitigación; comandos solo de plantillas | **PASS** — FR-010/FR-017 |
| VI — Reportes consolidables offline | Esquema aditivo 1.7.0; sigue consolidable | **PASS** |
| VII — Seguridad de la herramienta | Secretos siguen enmascarados; sin nueva superficie | **PASS** |
| Idioma | Confianza, evidencia y mensajes en español | **PASS** |

No hay violaciones. **Sin fuentes nuevas** (FR-016) y **sin IA** (FR-015): la feature mejora *cuándo* se
afirma y *con qué confianza*, no de dónde salen los datos ni los comandos.

## Project Structure

### Documentation (this feature)

```
specs/012-verified-incident-analysis/
├── spec.md          # done
├── plan.md          # this file
├── research.md      # Phase 0
├── data-model.md    # Phase 1
├── quickstart.md    # Phase 1
└── contracts/
    ├── verification.md       # confianza/evidencia, aplicabilidad y disponibilidad de fix (comportamiento)
    └── report-schema-delta.md # confidence + evidence + fix_availability (aditivo 1.7.0)
```

### Source Code (repository root) — áreas tocadas

```
internal/vulndb/match.go        # FR-008: versión no comparable → "no verificable" (señal), no silencio
pkg/reportschema/types.go       # 1.7.0: confidence + evidence por hallazgo; fix_availability en Fix
schemas/report.schema.json      # aditivo
pkg/reportschema/fixplan/        # FR-009/010/011: estado explícito de disponibilidad del fix
internal/detectors/malware/, internal/malintel/  # FR-001..004: corroboración; heurístico nunca "confirmado"
internal/findings/              # modelo unificado de confianza/evidencia por hallazgo (malware + vuln)
internal/report/ (html.go, tmpl) # superficie consistente de confianza/evidencia y "sin fix"
tests/nonet, tests/schema, testdata/golden  # puertas + fixtures etiquetados (falsos positivos, SC-006)
```

## Complexity Tracking

Ninguna. La feature endurece y hace honesta la verificación existente; no agrega dependencias, red, IA
ni fuentes de datos, y el cambio de esquema es aditivo.
