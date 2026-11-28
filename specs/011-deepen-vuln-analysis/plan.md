# Implementation Plan: Análisis y detección de vulnerabilidades más profundos

**Branch**: `011-deepen-vuln-analysis` · **Spec**: [spec.md](./spec.md) · **Date**: 2026-11-26

## Summary

Profundizar la detección **sin salir del modelo de solo lectura, offline y sin IA**. Cuatro frentes,
todos sobre la arquitectura de detectores actual: (US1) enriquecer los servicios expuestos con contexto
—interfaz, versión, CVE y estado del firewall— y priorizar por exposición real; (US2) detectar
credenciales/accesos débiles **por inspección** (cuentas sin contraseña, hashes de default conocidos,
SSH inseguro, secretos con permisos abiertos), nunca probando logins; (US3) una **correlación por
reglas deterministas** que arma caminos de ataque a partir de los hallazgos; (US4) nuevas clases por
inspección offline: TLS/certificados, configuración de servidor web, apps/CMS desactualizados y malas
configuraciones de contenedores. Nada se conecta, nada se explota, **nada requiere IA** (FR-015):
corre completo en servidores sin vLLM. No se copia código de ARTEX (AGPL-3.0, FR-014). El esquema sube
de **1.5.0 → 1.6.0** de forma aditiva (un bloque `attack_paths`); el resto va en la evidencia y las
reglas existentes.

## Technical Context

- **Language/Version**: Go (binario único estático, `CGO_ENABLED=0` — Principio II). Sin IA ni nuevas
  dependencias de runtime. Las listas (hashes de default, directivas inseguras conocidas) se **embeben**.
- **Building blocks (reused)**:
  - Registro de 10 detectores `internal/detectors/registry` y la interfaz `detectors.Detector`.
  - `internal/detectors/ports` (ya tiene `firewall.go` y exposición) → enriquecer con versión→CVE y
    firewall en la prioridad (US1).
  - `internal/detectors/accounts`, `hardening` (engine + checks + packs), `filesystem` (secretos,
    permisos) → nuevas comprobaciones de credenciales/acceso débil (US2).
  - `internal/rules` (motor de remediación con packs YAML embebidos) + convención de IDs
    `SA-<ÁREA>-<SEG>-NNN`, donde el segmento medio es el SO (`LNX`/`WIN`/`MAC`) **o** un subtipo
    (p. ej. `SA-FS-SEC-001`, `SA-FS-SUID-001`), según el patrón real del esquema
    `^SA-[A-Z]+-[A-Z0-9]+-[0-9]{3}$` → remediación de las nuevas clases y hallazgos.
  - `internal/findings` (diff, plan de acción, prioridad) → nueva **correlación de caminos de ataque**
    (US3) como paso de post-análisis determinista.
  - `pkg/reportschema` + `schemas/report.schema.json` → bloque `attack_paths` aditivo.
  - Base de vulnerabilidades offline (OSV/NVD) para el mapeo versión→CVE (US1/US4).
- **Storage**: ninguno nuevo. Reportes en disco local como hoy. Las reglas de correlación y las listas
  van embebidas en el binario (versionadas).
- **Schema**: `SchemaVersion` **1.5.0 → 1.6.0** (aditivo): un bloque de nivel superior `attack_paths` y
  campos opcionales de contexto de exposición en la evidencia del hallazgo. Lectores 1.5.0 ignoran lo
  desconocido; `schemas/report.schema.json` se actualiza aditivamente (consolidación de flota intacta,
  Principio VI).
- **Testing**: pruebas unitarias por detector con fixtures (salidas/configs reales); pruebas de la
  correlación con conjuntos de hallazgos sembrados; validación de esquema; integración en contenedores
  con casos sembrados (TLS vencido, SSH inseguro, CMS viejo, etc.). Las puertas `tests/nonet` y de solo
  lectura DEBEN seguir verdes, y DEBE existir una prueba de que el análisis completo corre **sin IA**.
- **Target platform**: los 200 servidores heterogéneos, **sin IA local**; Linux/Windows/macOS como hoy.
- **Project type**: herramienta CLI de un solo proyecto (Opción 1).
- **Performance goals**: mantener el presupuesto del análisis (≤ 10 min, ≤ 1 CPU sostenido por defecto,
  Restricciones) aun con las nuevas comprobaciones y la correlación.
- **Constraints**: sin red, sin puertos, sin explotar, sin login en vivo (Principios I/III; FR-005/FR-012);
  **sin IA ni dependencia de IA** (FR-013/FR-015); secretos enmascarados (Principio VII; FR-006); sin
  copiar ARTEX (FR-014); español.
- **Scale/scope**: miles de hallazgos por equipo; la correlación debe ser lineal/acotada para no romper
  el presupuesto de tiempo.

## Constitution Check

| Principio | Puerta | Estado |
|---|---|---|
| I — 100 % local, cero remoto (NO NEGOCIABLE) | Toda detección nueva es de solo lectura, offline; sin puertos ni conexiones; el firewall se lee, no se prueba | **PASS** — `tests/nonet` se mantiene verde |
| III — Solo lectura (NO NEGOCIABLE) | Sin explotar, sin login en vivo, sin fuerza bruta; credenciales por inspección de hash/config offline | **PASS** — FR-005/FR-012; pruebas de solo lectura verdes |
| II — Binario único, sin IA | Sin nuevas deps de runtime; listas embebidas; **cero IA** en el análisis | **PASS** — FR-013/FR-015; prueba de "corre sin IA" |
| IV — Remediación accionable | Cada clase/hallazgo nuevo trae guía completa y verificación | **PASS** — reusa `internal/rules` + packs |
| V — Análisis exhaustivo por estándares | Amplía cobertura (TLS, web, CMS, contenedor, exposición, credenciales) apoyándose en OSV/CIS offline | **PASS** — es justo lo que V pide |
| VI — Reportes consolidables offline | Esquema aditivo 1.6.0; sigue consolidable | **PASS** |
| VII — Seguridad de la herramienta | Secretos enmascarados; listas son datos, no ejecutables; sin nueva superficie de red | **PASS** — FR-006 |
| Idioma | Hallazgos, guía y mensajes en español | **PASS** |

No hay violaciones. Nada de esto requiere enmendar los Principios I/III (lo activo quedó fuera de
alcance, spec). **Restricción legal (no constitucional):** no se copia código de ARTEX (AGPL-3.0,
FR-014); las reglas y detectores se escriben de forma independiente — se registra en Complexity
Tracking como nota, no como excepción.

## Project Structure

### Documentation (this feature)

```
specs/011-deepen-vuln-analysis/
├── spec.md          # done
├── plan.md          # this file
├── research.md      # Phase 0
├── data-model.md    # Phase 1
├── quickstart.md    # Phase 1
└── contracts/
    ├── detection-coverage.md    # exposición, credenciales, nuevas clases (comportamiento)
    └── report-schema-delta.md   # attack_paths + contexto de exposición (aditivo 1.6.0)
```

### Source Code (repository root) — áreas tocadas

```
internal/detectors/ports/           # US1: versión→CVE + firewall en la prioridad de servicios expuestos
internal/detectors/accounts/        # US2: cuentas sin contraseña, hashes de default conocidos (offline)
internal/detectors/hardening/       # US2/US4: SSH inseguro, TLS/cert, config de servidor web, contenedor
internal/detectors/filesystem/      # US2: secretos/credenciales con permisos abiertos (enmascarados)
internal/detectors/appdeps/         # US4: apps web/CMS desactualizados detectables por archivos/versión
internal/findings/ (paths.go nuevo) # US3: correlación de caminos de ataque por reglas deterministas
internal/rules/packs/*.yaml         # remediación de las nuevas clases/IDs (SA-<ÁREA>-<OS>-NNN)
pkg/reportschema/types.go           # SchemaVersion 1.6.0; bloque AttackPaths + contexto de exposición
schemas/report.schema.json          # aditivo: attack_paths + campos de exposición opcionales
tests/nonet, tests/integration, tests/schema  # puertas + casos sembrados + prueba "sin IA"
```

## Complexity Tracking

- **Sin excepciones constitucionales.** La feature amplía detección dentro de los principios.
- **Nota legal (no es excepción de la constitución):** ARTEX es AGPL-3.0; no se copia su código. Las
  clases de hallazgos y reglas se reimplementan de forma independiente (FR-014).
- **Alcance acotado de "credenciales débiles" (research R2):** se detectan contraseñas **vacías**,
  **hashes de cuentas por defecto conocidos** y **políticas inseguras** por inspección offline; NO se
  crackean hashes salados ni se prueba fuerza bruta (sería explotación, Principio III).
