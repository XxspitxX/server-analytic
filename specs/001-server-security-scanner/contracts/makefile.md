# Contract: Menú `make`

Este contrato cubre US3, FR-032, FR-033, FR-034 y el Principio VIII.

## Menú interactivo

> Reemplazado por [specs/002-simplified-menu/contracts/menu-and-targets.md](../../002-simplified-menu/contracts/menu-and-targets.md) (menú de 2 opciones). La tabla de objetivos no interactivos sigue vigente; se agregan `package`, `analyze` y `sign`.

`make` (objetivo por defecto `menu`) muestra:

```text
╔══════════════════════════════════════════════╗
║        server-analytic · menú principal       ║
╚══════════════════════════════════════════════╝
  Construcción
   1) Compilar para este equipo              (make build)
   2) Compilar para todas las plataformas     (make build-all)
   3) Compilar binarios legacy                (make build-legacy)
  Validación
   4) Ejecutar pruebas                        (make test)
   5) Pruebas de integración (contenedores)   (make test-integration)
   6) Lint y análisis estático                (make lint)
   7) Buscar vulnerabilidades en el código    (make vuln-check)
   8) Verificar que el escáner no usa red     (make verify-nonet)
   9) Validación completa (4+6+7+8)           (make validate)
  Uso
  10) Analizar este equipo                    (make scan)
  11) Regenerar reportes HTML/MD              (make report INPUT=…)
  12) Abrir modo guiado                       (make guide)
  13) Consolidar reportes de flota            (make fleet DIR=…)
  14) Construir base de vulnerabilidades      (make db-build)
  Distribución
  15) Preparar paquete de distribución        (make dist)
  16) Release firmado (main + legacy)         (make release)
  17) Limpiar artefactos                      (make clean)
   0) Salir
Elige una opción:
```

Después de cada acción, el menú vuelve a mostrarse, salvo que se elija `0`. Una opción inválida
muestra un aviso y se vuelve a pedir.

## Objetivos no interactivos (FR-033)

| Objetivo | Efecto | Variables |
|----------|--------|-----------|
| `help` | Lista de objetivos con su descripción (generada a partir de comentarios `##`) | |
| `build` | Compila `bin/server-analytic` (y `server-analytic-db`) para el SO y la arquitectura actuales | `SA_DB_PUBKEY` |
| `build-all` | Genera `dist/bin/server-analytic_<os>_<arch>[.exe]` para todos los objetivos main, más `SHA256SUMS` (FR-034) | |
| `build-legacy` | Genera `dist/bin/server-analytic-legacy_<os>_<arch>[.exe]` con el toolchain Go 1.20 | `GO_LEGACY` (ruta del toolchain) |
| `test` | Ejecuta `go test ./... -race` (sin `-race` en 386/arm) y la validación de esquemas | |
| `test-integration` | Corre los escenarios de [quickstart.md](../quickstart.md) en contenedores de Debian, Ubuntu, Rocky, Alma, openSUSE, Alpine, Amazon Linux, Arch y una distribución "desconocida" | `RUNTIME=docker\|podman` |
| `lint` | Ejecuta `go vet`, `staticcheck`, `golangci-lint run` (con gosec) y el analizador propio `outfscheck` | |
| `vuln-check` | Ejecuta `govulncheck ./...` | |
| `verify-nonet` | Revisa el grafo de imports y la ejecución bajo `unshare --net` con `strace` (Linux) | |
| `validate` | Ejecuta `test`, `lint`, `vuln-check` y `verify-nonet` en ese orden | |
| `validate-legacy` | Ejecuta test, `go vet` y govulncheck sobre `legacy/` con el toolchain legacy, según la política de la constitución para legacy | `GO_LEGACY` |
| `scan` | Compila si hace falta y ejecuta `bin/server-analytic scan` | `ARGS` (flags adicionales) |
| `report` | Ejecuta `bin/server-analytic report --input $(INPUT) --formats $(FORMATS)` y regenera los reportes legibles sin volver a analizar. Si no se pasa `INPUT`, usa el `report.json` más reciente de `server-analytic-out/`; si no hay ninguno, falla con un mensaje (Principio VIII) | `INPUT` (opcional), `FORMATS ?= html,md` |
| `guide` | Ejecuta `bin/server-analytic guide` | |
| `fleet` | Ejecuta `bin/server-analytic fleet $(DIR)` | `DIR` (obligatoria) |
| `db-build` | Ejecuta `bin/server-analytic-db build --out dist/db/latest.sadb` | `SA_DB_KEY` |
| `dist` | Arma `dist/package/` con los binarios main y legacy, la base `.sadb` vigente, `SHA256SUMS` y el README de uso | |
| `release` | Exige un `validate` exitoso (incluye `validate-legacy`), luego ejecuta GoReleaser, que construye los binarios **main y legacy** con un único `SHA256SUMS`, firma minisign de ese archivo y un SBOM CycloneDX por cada binario, legacy incluidos (Principio VII) | `SA_SIGN_KEY`, `GO_LEGACY` |
| `clean` | Borra `bin/`, `dist/` y los archivos de cobertura | |

## Matriz de `build-all`

| GOOS | GOARCH | Notas |
|------|--------|-------|
| linux | amd64, arm64, 386, arm (GOARM=7), arm (GOARM=6) | GOARM=6 cubre Raspberry Pi antiguas |
| windows | amd64, arm64, 386 | `.exe` |
| darwin | amd64, arm64 | |

Todos con `CGO_ENABLED=0 -trimpath -ldflags "-s -w -buildid= -X …version"`.

## Matriz de `build-legacy`

| GOOS | GOARCH | Sistemas |
|------|--------|----------|
| linux | amd64, 386 | kernel 2.6.32–3.1 (RHEL/CentOS 6) |
| windows | amd64, 386 | 7 / Server 2008 R2 / 2012 / 2012 R2 |
| darwin | amd64 | macOS 10.13–12 |

## Códigos de salida

- `0` si el objetivo tuvo éxito y distinto de cero si falló, para que cualquier pipeline pueda
  usarlo.
- `make scan` propaga el código de salida del escáner (0–4 según la severidad).
