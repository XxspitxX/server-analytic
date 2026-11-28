# Implementation Plan: Menú simplificado de dos opciones

**Branch**: `002-simplified-menu` | **Date**: 2026-11-19 | **Spec**: [spec.md](spec.md)

**Input**: Feature specification from `/specs/002-simplified-menu/spec.md`

## Summary

El menú pasa de 17 opciones a 2, con etiquetas en inglés:

- **`1) Build package for servers`** (`make package`): un script de etapas que, sin pedir nada,
  ejecuta:
  1. crea las llaves si faltan (base y release);
  2. actualiza la base si tiene más de 7 días;
  3. corre todas las validaciones de release, con reutilización segura;
  4. compila main y legacy;
  5. firma `SHA256SUMS` y genera los SBOM;
  6. arma el zip de forma atómica.

  Cierra con un resumen por etapa en inglés.
- **`2) Scan this machine`** (`make analyze`): compila si hace falta, importa la base y analiza.
  El resumen final va en inglés.

Los scripts del zip pasan a `run.sh`, `run.bat` y `README.txt`, en inglés. Los objetivos
individuales siguen igual.

## Technical Context

**Language/Version**:
- POSIX sh para la orquestación (`scripts/package.sh`, `scripts/analyze.sh`, `scripts/menu.sh`).
- Go 1.27 para el subcomando `sign` y el helper `scansummary`.
- Go 1.20.14 para el flavor legacy (sin cambios).

**Primary Dependencies**:
- Las existentes: cobra y go-minisign, vía `vulndb.Sign`.
- Herramientas de la estación que se instalan solas si faltan: staticcheck, govulncheck,
  golangci-lint, cyclonedx-gomod y go1.20.14.
- `zip`, que debe estar instalado: es el único requisito manual y su falta se explica.

**Storage**: archivos en `dist/` (logs, sello de validación, staging, zip) y `keys/`. Nada nuevo
en los servidores.

**Testing**:
- `go test` para `sign` y `scansummary`.
- Una prueba de shell, `tests/package/package_test.sh`, ejecutada por `go test` mediante un
  wrapper, para el orden de etapas, el bloqueo por falla y la atomicidad, con etapas simuladas
  por variables `SA_STAGE_CMD_*`.
- Los escenarios de [quickstart.md](quickstart.md).

**Target Platform**:
- Estación de desarrollo Linux o macOS para `make package` y `make analyze`.
- `run.sh` y `run.bat`, en todas las plataformas actuales.

**Project Type**: CLI y herramientas de build del repositorio existente.

**Performance Goals**: una segunda corrida de `make package` con base y fuentes sin cambios
tarda menos de la mitad que la primera (SC-004).

**Constraints**:
- Cero entradas interactivas en las opciones 1 y 2.
- Todo el texto propio en inglés.
- No se toca el binario del escáner salvo la etiqueta de la carpeta de reportes del zip.

**Scale/Scope**:
- 3 scripts de shell, 1 subcomando y 1 helper de Go.
- Cambios en el Makefile y en 3 archivos del paquete.
- Documentación: `docs/USO.md` y `README.md`.

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-check after Phase 1 design.*

| Principio | Cumple | Cómo |
|-----------|--------|------|
| I. Cero red | ✅ | Solo la estación usa la red (base y herramientas). El escáner y `run.sh` no cambian su comportamiento de red. `verify-nonet` sigue en la validación |
| II. Binario único multiplataforma | ✅ | Mismos 10 objetivos main y 5 legacy. Ahora los binarios legacy son obligatorios en el zip |
| III. Solo lectura | ✅ | `run.sh` conserva la lógica de carpeta propia o alternativa. No se agregan escrituras al escáner |
| IV. Remediación accionable | ✅ | Sin cambios en hallazgos. Los errores del menú incluyen `Action:` (FR-011) |
| V. Análisis exhaustivo | ✅ | Sin cambios |
| VI. Reportes consolidables | ✅ | El esquema no cambia. Solo cambia el nombre de la carpeta `reports/` del zip |
| VII. Seguridad de la herramienta | ✅ Mejora | El zip pasa a tener checksums **firmados** y SBOM por binario, legacy incluidos (antes no). Las validaciones de release son obligatorias antes de armarlo. `validate-legacy` incorpora staticcheck y gosec sobre `legacy/` (antes faltaban). El triage legacy firmado sigue siendo una puerta humana. No hay dependencias nuevas de Go |
| VIII. Menú make | ✅ | El menú sigue numerado y es el objetivo por defecto. `build`, `build-all`, `test`, `lint`, `vuln-check`, `scan`, `report`, `release` y `clean` siguen invocables. `make help` lista los avanzados. El modo guiado de la CLI no cambia |

**Resultado**: pasa, sin violaciones que justificar.

**Re-check post-diseño**: pasa. El diseño agrega una segunda llave (release), que refuerza VII, y
no relaja ninguna regla. El orden base → validación (R2) mantiene la validación antes de
compilar y empaquetar.

## Project Structure

### Documentation (this feature)

```text
specs/002-simplified-menu/
├── plan.md
├── research.md
├── data-model.md
├── quickstart.md
├── contracts/
│   ├── menu-and-targets.md
│   └── package-layout.md
├── checklists/requirements.md
└── tasks.md             # /speckit-tasks
```

### Source Code (repository root)

```text
Makefile                          # objetivos package, analyze; paquete → alias; help sin cambios
scripts/
├── menu.sh                       # 2 opciones + salir, en inglés
├── package.sh                    # NUEVO: etapas keys→database→validate→build→sign→zip + resumen
└── analyze.sh                    # NUEVO: build, import, scan, resumen en inglés
package/
├── run.sh                        # antes ejecutar.sh, mensajes en inglés, reports/
├── run.bat                       # antes ejecutar.bat (CRLF)
└── README.txt                    # antes LEEME.txt (CRLF)
dbbuilder/cli.go                  # subcomando sign
internal/tools/scansummary/       # NUEVO: lee report.json e imprime el resumen en inglés
tests/package/                    # NUEVO: pruebas del orquestador con etapas simuladas
docs/USO.md, README.md            # guía reducida a 2 flujos + sección de opciones avanzadas
specs/001-server-security-scanner/contracts/makefile.md   # nota: el menú lo reemplaza el contrato 002
```

**Structure Decision**: se mantiene la estructura del repositorio de la funcionalidad 001. La
orquestación vive en `scripts/`, junto a `menu.sh`. Las piezas de Go van donde ya viven sus
vecinos: el subcomando con el builder de la base, y el helper con `internal/tools/outfscheck`.

## Complexity Tracking

Sin violaciones de la constitución.
