# Data Model: Menú simplificado de dos opciones

Esta funcionalidad no agrega datos persistentes al escáner. Sus entidades son estado de la
estación de desarrollo, guardado en `dist/` y `keys/` (ambos en `.gitignore`).

## Etapa (Stage)

Una etapa de `make package`.

| Campo | Valores | Regla |
|-------|---------|-------|
| `id` | `keys`, `database`, `validate`, `build`, `sign`, `zip` | Orden fijo (research R2) |
| `status` | `PENDING` → `RUNNING` → `OK` \| `WARN` \| `SKIPPED` \| `FAILED` \| `INTERRUPTED` | Solo `OK`, `WARN` y `SKIPPED` permiten seguir |
| `duration` | segundos | Se muestra como `1m12s` |
| `note` | texto en inglés, una línea | Obligatorio en `WARN`, `SKIPPED` y `FAILED` |
| `action` | texto en inglés, una línea | Obligatorio en `FAILED`: qué hacer para resolverlo (FR-011) |
| `log` | `dist/logs/<id>.log` | Salida completa de las herramientas; se sobrescribe en cada corrida |

Transiciones:

- `FAILED` o `INTERRUPTED` en cualquier etapa deja las siguientes en `PENDING` y no se renombra
  ningún `.tmp` al nombre final.
- `validate` puede tener subetapas `SKIPPED`: integración sin contenedores, o fuentes sin
  cambios (R4). La etapa queda `OK` si ninguna subetapa falló.
- `database` queda en `WARN` en dos casos: faltaron fuentes, o la reconstrucción falló y se usó
  la base anterior.

## Resumen de preparación (Package Summary)

Se imprime al final, o al interrumpir. Lista cada etapa con su `status`, `duration` y `note`, y
agrega:

- `missing_sources`: las fuentes de la base que fallaron (puede estar vacío);
- `zip_path` y `zip_size`: solo si `zip` quedó `OK`;
- `next_step`: siempre la misma línea, `On each server: unzip, then run sudo ./run.sh (Windows:
  run.bat as Administrator)`;
- `keys_created`: si es verdadero, agrega el aviso de compatibilidad del edge case.

## Sello de validación (Validation Stamp)

`dist/.state/validated` contiene una línea: `<sha256 de las fuentes> <fecha ISO>`.

- **Se escribe** solo cuando `test`, `lint`, `verify-nonet` y `test-integration` terminan en
  `OK`. Si `test-integration` quedó `SKIPPED`, el sello se escribe sin la marca `+integration` y
  la próxima corrida con contenedores disponibles la vuelve a ejecutar.
- **El hash cubre** `**/*.go`, `go.mod`, `go.sum`, `legacy/**`, `schemas/**`, `internal/rules/**`
  y `Makefile`, más la salida de `go version`, `go1.20.14 version`, `staticcheck -version`,
  `golangci-lint version` y `gosec -version`.
- **No cubre** `vuln-check` ni `validate-legacy`: esas dos se ejecutan siempre.

## Llaves (Key Pair)

| Llave | Archivos | Uso | Viaja en el zip |
|-------|----------|-----|-----------------|
| Base | `keys/sa-db.key`, `keys/sa-db.pub` | Firma `latest.sadb`; la `.pub` se compila en los binarios | Solo la pública, dentro de los binarios |
| Release | `keys/sa-release.key`, `keys/sa-release.pub` | Firma `SHA256SUMS` del paquete | `release.pub` (para auditoría) |

Ciclo de vida:

- Se crean solo si falta la `.key`.
- Nunca se sobrescriben.
- Si existe la `.key` pero falta la `.pub`, la etapa `keys` queda en `FAILED` (R10).

## Resumen de análisis (Scan Summary, opción 2)

Lo produce `internal/tools/scansummary` leyendo `report.json`. Usa los campos `summary.by_severity`
y `status` del esquema 1.x, y la ruta del directorio. Ejemplo:

```text
Scan finished (status: complete)
  Critical 2 · High 5 · Medium 11 · Low 30 · Info 4
  Report: server-analytic-out/myhost-20261119T1530/report.html
```
