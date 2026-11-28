# Implementation Plan: Actualización de la base en servidores desplegados

**Branch**: `014-fleet-db-update` | **Date**: 2026-11-26 | **Spec**: [spec.md](./spec.md)

**Input**: Feature specification from `specs/014-fleet-db-update/spec.md`

## Summary

Mantener la detección al día en servidores ya desplegados **sin red en el análisis** y **sin canal nuevo**: refrescar la base `.sadb` **regularmente** en el build (CVEs, hashes recientes, YARA, baseline de spec 013), firmarla y versionarla; la base viaja en el **zip de `make package`** (canal existente); el servidor la **verifica e instala atómicamente** (reutiliza `vulndb.Import`); y la **flota** muestra la antigüedad de la base de cada equipo. Es casi toda **orquestación** de piezas que ya existen.

## Technical Context

**Language/Version**: Go 1.27, binario único, `CGO_ENABLED=0`.

**Primary Dependencies**: ninguna nueva. Reutiliza `internal/vulndb` (`Import` atómico + `VerifySignature`, ya existe), `dbbuilder` / `make db-build` / `stage_database` de `scripts/package.sh` (refresco de base), `internal/fleet` (`make fleet`, consolidación) y el `VulnDBInfo` del reporte (que ya trae `Version`, `GeneratedAt`, `AgeDays`, `Stale`).

**Storage**: base `.sadb` firmada y versionada (ya existe), empaquetada en el zip; proyecto por host en `server-analytic-out/<host>/` (spec 009) de donde la flota lee `VulnDBInfo`.

**Testing**: `go test ./...`, `tests/schema`, `tests/integration` (import atómico en contenedor), `tests/nonet` (cero red en el análisis). `tests/package` para la etapa de base.

**Target Platform**: estación de build (internet) + 200 servidores offline.

**Project Type**: CLI / herramienta de un solo binario.

**Performance Goals**: el refresco de base no debe alargar el empaquetado más allá de lo actual (reutiliza la etapa 2); la vista de flota debe listar cientos de equipos en segundos.

**Constraints**: el **análisis** NO abre red ni usa IA (Principio I/II); la actualización es un paso separado; firma verificada antes de activar; esquema aditivo.

**Scale/Scope**: 200 servidores; una base por equipo.

## Constitution Check

| Principio | Gate | Cumple |
|-----------|------|--------|
| I — local, sin red en el análisis | El análisis no cambia (sigue leyendo la base local). El refresco ocurre en el build; la distribución es el zip; el servidor solo verifica firma e instala un archivo local. Ninguna red en el análisis. | ✅ (`tests/nonet`) |
| II — binario único, sin IA en el núcleo | Cero dependencias nuevas; la IA/enriquecimiento siguen en el build. | ✅ |
| III — solo lectura | La instalación de base escribe solo en el directorio de datos propio de la herramienta (import atómico existente), no en el sistema analizado. | ✅ |
| IV — remediación de plantillas | Sin cambios: los comandos de corrección siguen de plantillas versionadas; actualizar la base NO cambia su origen. | ✅ |
| V — detección exhaustiva | Una base más fresca mejora la cobertura; no se degrada por defecto (FR-005). | ✅ |
| VI — esquema aditivo | La flota expone campos ya existentes (`VulnDBInfo`); si se agregan al reporte de flota, son aditivos. | ✅ |
| VII — firma, sin fuga | Toda base activada DEBE tener firma válida (FR-003/FR-008), reutilizando `VerifySignature`. | ✅ |

**Resultado**: sin violaciones. El riesgo clásico (que "actualizar en tiempo real" implique red en el servidor) se evita por diseño: la distribución es el zip y el servidor solo valida/instala un archivo.

## Project Structure

### Documentation (this feature)
```
specs/014-fleet-db-update/
├── spec.md, plan.md, research.md, data-model.md, quickstart.md
├── contracts/{db-refresh-and-install.md, fleet-staleness.md}
└── checklists/requirements.md
```

### Source Code (repository root)
```
scripts/menu.sh                 # US1/US2: opciones de menú (refrescar base, actualizar base de un equipo)
scripts/package.sh stage_database  # US1: refresco regular (ya existe; se expone/programa)
Makefile (db-build)             # US1: objetivo de refresco; opción programable
internal/vulndb/activate.go     # US2: Import atómico + firma (YA EXISTE; se reutiliza)
cmd/server-analytic-db (import) # US2: instalar una .sadb nueva en un equipo (YA EXISTE)
internal/fleet/{fleet.go,render.go,templates} # US3: columna versión/antigüedad de base por host
pkg/reportschema (VulnDBInfo)   # US3: datos de base por host (YA EXISTEN: Version/GeneratedAt/AgeDays/Stale)
docs/                           # documentación del flujo de actualización
```

**Structure Decision**: single project. **No se crea criptografía ni canal nuevo**: se orquestan `vulndb.Import` (instalación segura), `stage_database`/`db-build` (refresco) y `internal/fleet` (visibilidad), más opciones de `make menu`.

## Complexity Tracking

| Riesgo | Mitigación |
|--------|------------|
| Que "tiempo real" se interprete como red en el servidor | Distribución por el zip; el servidor solo valida/instala un archivo local; `tests/nonet` sigue verde |
| Degradar la base con una más vieja | FR-005: advertir y no degradar salvo acción explícita; la versión/fecha de `VulnDBInfo` permite comparar |
| Instalar una base no firmada/corrupta | Reutiliza `VerifySignature` + import atómico con rollback (FR-003/FR-004); ya probado (spec 002) |
