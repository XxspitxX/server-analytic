# Implementation Plan: Comandos de solución coherentes con el sistema y con el origen del hallazgo

**Branch**: `007-coherent-fix-commands` | **Date**: 2026-11-24 | **Spec**: [spec.md](spec.md)

**Input**: Feature specification from `/specs/007-coherent-fix-commands/spec.md`

## Summary

Hoy la guía de una dependencia vulnerable sale de una sola plantilla por lenguaje: "entre a la
carpeta y actualice". Por eso un programa compilado recibe `go get`, un paquete instalado recibe
`pip install` con cualquier intérprete y un `requirements.txt` no se modifica.

El enfoque:

1. **El inventario anota el origen** de cada dependencia: programa compilado, paquete instalado,
   archivo de proyecto o instalación del lenguaje. También anota si es directa o transitiva, el
   dueño (paquete del SO, snap/flatpak/Homebrew, código en el equipo, proveedor) y, para Python,
   el intérprete exacto del entorno.
2. **El detector** calcula una sola versión objetivo por componente y marca los archivos de
   prueba.
3. **Un armador de comandos nuevo** produce los pasos y la verificación según origen × sistema
   (contrato en `contracts/remediation-commands.md`). Usa comillas de la shell correcta y `sudo`
   solo donde corresponde.
4. **El plan** usa esa versión en el título, no crea soluciones para archivos de prueba y da un
   motivo de "solo guía" por origen.

Detalle de las decisiones en [research.md](research.md) (R1–R10).

## Technical Context

**Language/Version**: Go 1.27 (toolchain go1.27.4); el módulo legacy (Go 1.20) no cambia

**Primary Dependencies**: las actuales: `debug/buildinfo` y `golang.org/x/mod/modfile` (para el
módulo principal de binarios y `go.mod`), `go.yaml.in/yaml/v3` (plantillas) y
el lector TOML propio de `internal/inventory/apps.go` (`Cargo.toml`, `pyproject.toml`). No se
agregan dependencias.

**Storage**: N/A (reporte JSON; esquema 1.2.0 → 1.3.0, campos opcionales)

**Testing**: `go test` (unitarias y doradas en `internal/inventory`, `internal/remediation`,
`internal/detectors/appdeps`, `pkg/reportschema/fixplan`); integración en contenedores
(`tests/integration`, `-tags integration`) con base de prueba `vulndbtest`; paquetes de prueba
locales sin red para ejecutar los pasos y volver a analizar (quickstart §3)

**Target Platform**: Linux (debian, rhel, suse, alpine, arch, amazon, oracle), macOS y Windows;
mismas plataformas de `make build-all`

**Project Type**: CLI (binario único) con reporte JSON/HTML/MD

**Performance Goals**: el análisis completo no debe tardar más de un 5 % más en el reporte de
referencia (754 soluciones). Las búsquedas nuevas (dueño, intérprete, manifiesto de al lado) se
hacen una vez por ubicación y se guardan en caché.

**Constraints**: sin red y en solo lectura (sysfs); sin ejecutar gestores ni intérpretes durante
el análisis; los comandos de guía nunca los ejecuta la herramienta; validación `safeargs` (S5)

**Scale/Scope**: unas 8 000 dependencias y 754 soluciones en la máquina de referencia; 200
servidores

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-check after Phase 1 design.* (Constitución v2.3.0)

| Principio | Cumple | Cómo |
|-----------|--------|------|
| I. Cero red | ✅ | Dueño, intérprete y directa/transitiva salen de archivos ya en disco. Nada se consulta afuera |
| II. Binario único en Go | ✅ | Sin dependencias nuevas; mismo binario por plataforma (decisión del responsable: seguir en Go) |
| III. Solo lectura; Apply S1–S10 | ✅ | El análisis solo lee con sysfs (no ejecuta `dpkg -S`, `pip` ni `winget`). Las guías de dependencias siguen "solo guía": la herramienta no las ejecuta. En la sesión paso a paso son pasos manuales (S10, modo paso a paso sin cambios). S5: todo nombre, versión y ruta pasa `safeargs` o el paso sale sin comando |
| IV. Remediación accionable | ✅ | Pasos y comandos exactos para el sistema y el origen; verificación por solución; una sola versión (la mínima que corrige todo); ningún hallazgo Medio+ fuera del plan (los de prueba pasan a Info, R9) |
| V. Estándares | ✅ | No cambia qué se detecta ni la severidad de producción |
| VI. Reportes versionados | ✅ | Esquema 1.3.0 con campos opcionales; `schemas/report.schema.json` actualizado; lectores 1.2.0 siguen funcionando (`fleet`) |
| VII. Seguridad de la herramienta | ✅ | Las rutas y nombres leídos del disco son datos no confiables: se citan por shell y se validan antes de entrar a un comando. Pruebas con rutas con espacios, comillas, `$` y caracteres de control |
| VIII / Idioma | ✅ | Descripciones y títulos en español; motivos de "solo guía" en inglés como los actuales (2.2.1); comandos sin traducir |
| Legacy | ✅ | Fuera de alcance: el módulo `legacy/` no analiza dependencias de aplicaciones ni comparte `internal/inventory`/`internal/remediation`; no cambia |

**Resultado**: pasa, sin violaciones.

**Re-check post-diseño**: pasa. El contrato no agrega ninguna ejecución. Los pasos con
`sudo` son texto de guía, como hoy. El único cambio de severidad (archivos de prueba → Info)
sale de la decisión Q1 de la spec y deja todos los hallazgos visibles.

## Project Structure

### Documentation (this feature)

```text
specs/007-coherent-fix-commands/
├── plan.md                         # Este archivo
├── research.md                     # R1–R10
├── data-model.md                   # Component.origin/owner/env/direct, evidencia, Fix
├── quickstart.md                   # Validación de punta a punta
├── contracts/
│   └── remediation-commands.md     # Pasos y verificación por origen × sistema
├── checklists/requirements.md
└── tasks.md                        # /speckit-tasks
```

### Source Code (repository root)

```text
pkg/reportschema/
├── types.go                  # Component.Origin/Direct/Owner/Env/ProjectDir/TestFixture; DepOwner; DepEnv;
│                             # Fix.ToVersionDev; SchemaVersion 1.3.0
└── fixplan/fixplan.go        # to_version = target_version; sin soluciones para test_fixture;
                              # título por origen; guide_only_reason por origen
schemas/report.schema.json    # campos nuevos (opcionales)

internal/inventory/
├── apps.go                   # origen por parser; módulo principal del binario Go; direct (R5);
│                             # project_dir; test_fixture (R9)
├── origin.go        (NUEVO)  # dueño (R2) e intérprete (R3), con caché por carpeta
├── origin_test.go   (NUEVO)
└── platform_windows.go       # InstallLocation + DisplayName de Uninstall (R2.5)

internal/detectors/appdeps/
└── appdeps.go                # target_version por componente (R6), test_fixture → Info,
                              # variables nuevas para la plantilla

internal/remediation/
├── depcmd.go        (NUEVO)  # armador de pasos y verificación por origen × sistema (contrato);
│                             # comillas por shell; elevación (R7)
├── depcmd_test.go   (NUEVO)  # tabla del contrato completa por sistema
├── templates/vuln-app.yaml   # variantes por origen usando las variables de depcmd
└── fixcmd.go                 # sin cambios de firma (lo usa malware, spec 006)

tests/integration/
└── depfix_test.go   (NUEVO)  # E2E en contenedores: seguir la guía con paquetes locales y
                              # volver a analizar (quickstart §3)

testdata/
├── golden/report-depfix-*.json  (NUEVO)  # reportes de referencia por sistema
└── depfix/                      (NUEVO)  # árboles de prueba: venv, pyenv, binario de paquete,
                                           # binario con código, vendor, lockfiles directa/transitiva

docs/USO.md, docs/ARQUITECTURA.md         # cómo leer una solución según su origen
```

**Structure Decision**: proyecto único (estructura actual). Lo nuevo va en archivos propios
(`origin.go`, `depcmd.go`) para no chocar con la spec 006, que está tocando `fixcmd.go`,
`fixplan.go` y `types.go` en otra sesión (R10).

## Riesgos y cómo se mitigan

- **macOS y Windows no corren en contenedores.** SC-003 pide ejecutar los pasos también ahí. Se
  cubre con reportes dorados por sistema (forma exacta de cada comando) y una validación manual
  en un equipo real (quickstart §4), anotada en `validation.md`. Linux se valida automáticamente
  de punta a punta.
- **Cambios simultáneos con la 006.** Solo se agregan campos y funciones; antes de implementar
  se revisa el estado de `types.go` y `fixplan.go` y se integra sobre lo que haya.
- **Heurísticas de carpeta de aplicación (`vendor`).** Si la carpeta no coincide con ningún
  patrón, la guía nombra la carpeta del binario: nunca inventa un comando.

## Complexity Tracking

Sin violaciones de la constitución.
