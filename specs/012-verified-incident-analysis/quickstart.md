# Quickstart / Validation: Verificación de incidentes (012)

Valida la feature de extremo a extremo. Todo es **offline, de solo lectura y sin IA**. Ejecutar en un
equipo de prueba propio o con fixtures etiquetados.

## Prerequisites

- `server-analytic` compilado (`make build`).
- Una base `.sadb` con avisos (OSV + distro) para la verificación de aplicabilidad y fix.
- Fixtures etiquetados (verdaderos/falsos) para malware y vulnerabilidad.

## Scenario 1 — Malware confirmado vs. sospechoso (US1, FR-001..FR-004, SC-001)

1. Sembrar un archivo con **hash de malware conocido** y otro que solo dispara una **heurística débil**.
2. **Esperado**: el primero sale `confidence = confirmed` con su evidencia (hash/firma); el segundo
   `suspected`, separado y sin tono de amenaza confirmada; un archivo legítimo no sale como amenaza. Un
   archivo sin hash/firma **nunca** es `confirmed`.

## Scenario 2 — La vulnerabilidad aplica de verdad (US2, FR-005..FR-008, SC-002)

1. Tomar un componente en una versión **dentro** del rango afectado y el mismo en una versión **ya
   corregida**; además un componente con **nombre que coincide en otro ecosistema**.
2. **Esperado**: la versión en rango se reporta; la ya corregida y la de otro ecosistema **no**; una
   versión **no comparable** se reporta como `unverifiable` (no en silencio).

## Scenario 3 — Fix real y utilizable (US3, FR-009..FR-011, SC-003)

1. Tomar una vuln con **versión corregida publicada** para la distro, otra **sin fix publicado**, y otra
   **solo en dev**.
2. **Esperado**: la primera recomienda la versión real (`fix_availability = available`); la segunda dice
   "sin corrección publicada todavía" (`no_fix`) con mitigación y **sin** comando de upgrade falso; la
   tercera se marca `dev_only` (no utilizable como estable).

## Scenario 4 — Confianza + evidencia consistentes (US4, FR-012..FR-014, SC-004)

1. Abrir varios incidentes (malware y vulnerabilidad).
2. **Esperado**: cada uno expone su `confidence` y `evidence_signals` (señal, fuente, fuerza) con el
   **mismo vocabulario** entre tipos; los de baja confianza explican por qué.

## Scenario 5 — Sin red y sin IA (FR-015, SC-005)

1. Ejecutar el análisis completo en un entorno **sin red y sin IA**.
2. **Esperado**: termina completo; `tests/nonet` y la prueba "corre sin IA" (spec 011) siguen verdes; la
   verificación no intenta conectarse a nada.

## Scenario 6 — Reducción de falsos positivos (SC-006)

1. Correr el análisis sobre el conjunto de fixtures etiquetados (verdaderos/falsos).
2. **Esperado**: menos falsos positivos de malware y de vulnerabilidad que el comportamiento actual, de
   forma reproducible y medible.

## Gate checks (must stay green)

- `go test ./internal/vulndb/ ./internal/findings/ ./internal/detectors/malware/ ./pkg/reportschema/...`
- `go test ./tests/schema/` — enums `confidence`/`fix_availability`; golden 1.6.0 válidos (1.7.0 aditivo).
- `go test -tags integration ./tests/nonet/` — sin red ni IA en el análisis.
- `make lint` (incl. `outfscheck`) — solo lectura; escrituras en dirs propios.
