# Implementation Plan: Fuentes de reglas configurables y refresco simple

**Branch**: `015-rule-feeds` | **Date**: 2026-11-27 | **Spec**: [spec.md](./spec.md)

**Input**: Feature specification from `specs/015-rule-feeds/spec.md`

## Summary

Hacer **operables y configurables** las fuentes de reglas que ya existen (`dbbuilder/sources`, interfaz `Source`): un **refresco en un paso desde `make menu`** (US1) y la posibilidad de **listar y habilitar/deshabilitar** fuentes **por configuración** (US2). Todo se cura en el build (internet); el escáner sigue 100% offline consumiendo lo horneado; la distribución es por el zip (spec 014). Es casi toda **orquestación**: el motor de selección (`--sources`/`DB_SOURCES`), la resiliencia del build y el manifiesto por fuente ya están.

## Technical Context

**Language/Version**: Go 1.27, binario único, `CGO_ENABLED=0`.

**Primary Dependencies**: ninguna nueva. Reutiliza `dbbuilder` (interfaz `Source`, `parseSources`, el flag `--sources`, el build resiliente con errgroup), `internal/vulndb` (el manifiesto registra cada `Source` con `FetchedAt`), el flujo de firma/zip (spec 014) y `make db-build`/`db-refresh`.

**Storage**: un **archivo de configuración de fuentes** (habilitadas) en el repo/estación de build, con valores por defecto seguros (= `all`); la base `.sadb` firmada no cambia de formato (el manifiesto ya lista las fuentes).

**Testing**: `go test ./...` (dbbuilder, cli), `tests/package`, `tests/nonet` (el análisis sigue sin red). Tests de `parseSources`/config.

**Target Platform**: estación de build (internet); 200 servidores offline (sin cambios).

**Project Type**: CLI / herramienta de un solo binario.

**Performance Goals**: el refresco no debe ser más lento que `db-build` actual; listar fuentes es instantáneo.

**Constraints**: obtención de reglas solo en el build; análisis sin red ni IA; valores por defecto seguros (sin config = comportamiento actual); esquema sin cambios.

**Scale/Scope**: ~10 fuentes de reglas existentes; 200 servidores.

## Constitution Check

| Principio | Gate | Cumple |
|-----------|------|--------|
| I — local, sin red en el análisis | Las fuentes se obtienen en el build; el escáner solo lee la base. Sin endpoint en vivo en los servidores. | ✅ (`tests/nonet`) |
| II — binario único, sin IA en el núcleo | Cero dependencias nuevas; la curación/IA siguen en el build. | ✅ |
| III — solo lectura | La config de fuentes vive en el build; el análisis no cambia. | ✅ |
| IV — remediación de plantillas | Sin cambios: comandos siguen de plantillas versionadas. | ✅ |
| V — detección exhaustiva | Por defecto, todas las fuentes activas (FR-009); deshabilitar es decisión explícita del operador. | ✅ |
| VI — esquema aditivo | El manifiesto ya lista las fuentes; no cambia el esquema del reporte. | ✅ |
| VII — firma, mínimas deps | La base sigue firmada; la config no toca secretos (credenciales opcionales enmascaradas como hoy). | ✅ |

**Resultado**: sin violaciones. El riesgo (que "api de reglas" implique red en el servidor) se evita: las fuentes son del build; el servidor consume offline.

## Project Structure

### Documentation (this feature)
```
specs/015-rule-feeds/
├── spec.md, plan.md, research.md, data-model.md, quickstart.md
├── contracts/{rule-sources-config.md, refresh-and-list.md}
└── checklists/requirements.md
```

### Source Code (repository root)
```
dbbuilder/cli.go                 # US1/US2: --sources (YA EXISTE) + leer la config de fuentes; subcomando "sources" (listar)
dbbuilder/sources/*.go           # interfaz Source + fuentes (YA EXISTEN); sin cambios de contenido
internal/vulndb (manifest)       # YA registra cada fuente con FetchedAt (base del "listar con última actualización")
scripts/menu.sh                  # US1: opción "Update rules"; (listar fuentes como submenú/ayuda)
Makefile                         # db-refresh (YA, spec 014) + objetivo para listar fuentes; leer la config
<config de fuentes> (nuevo)      # US2: archivo de fuentes habilitadas, con default seguro (all)
docs/USO.md                      # documentar el flujo simple
```

**Structure Decision**: single project, extendiendo `dbbuilder`. **No se crean fuentes ni criptografía nuevas**: se agrega (1) un archivo de configuración de fuentes habilitadas leído por el build, (2) un subcomando/vista para **listar** fuentes con su última actualización, (3) el cableado de `make menu`. El motor de selección (`--sources`) y la resiliencia ya existen.

## Complexity Tracking

| Riesgo | Mitigación |
|--------|------------|
| Que deshabilitar fuentes degrade la detección sin que el operador lo note | Default seguro = todas activas (FR-009); el reporte de build indica qué fuentes entraron; listar muestra el estado |
| Duplicar el refresco de spec 014 | US1 **reutiliza** `db-refresh`/`db-build`; no se crea un segundo pipeline |
| Credenciales de fuentes (p. ej. abuse.ch) en la config | Igual que hoy: la clave va por flag/entorno enmascarada, no en texto plano en la base (manifiesto sanitizado, spec abuse.ch) |
