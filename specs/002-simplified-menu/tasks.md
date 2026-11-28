---
description: "Task list for 002-simplified-menu"
---

# Tasks: Menú simplificado de dos opciones

**Input**: Design documents from `/specs/002-simplified-menu/`

**Prerequisites**: plan.md, spec.md, research.md, data-model.md, contracts/, quickstart.md

**Tests**: el plan pide pruebas para el subcomando `sign`, el helper `scansummary` y el orquestador
(`tests/package/`). Se incluyen antes de su implementación.

**Organization**: tareas agrupadas por historia de usuario (US1 y US2 son P1; US3 es P3).

## Format: `[ID] [P?] [Story] Description`

- **[P]**: se puede hacer en paralelo (archivos distintos y sin dependencias pendientes).
- **[Story]**: US1, US2 o US3.
- Rutas relativas a la raíz del repositorio.
- Regla de idioma (FR-013): todo texto nuevo que se imprime en pantalla desde scripts, Makefile o
  helpers de esta funcionalidad va en **inglés**. Los comentarios de código pueden seguir en
  español. Los mensajes del binario del escáner no se tocan (FR-014).

---

## Phase 1: Setup

**Purpose**: estructura y archivos ignorados.

- [X] T001 Agregar a `.gitignore` las entradas `keys/*.key` (ya existe; verificar), `dist/logs/`, `dist/.state/`, `dist/.work/`, `*.zip.tmp` y `dist/server-analytic.tmp/`. Las tres últimas ya quedan cubiertas por `dist/`; agregarlas igual de forma explícita, como documentación
- [X] T002 [P] Crear los directorios `scripts/lib/`, `tests/package/` e `internal/tools/scansummary/` con un `doc.go` (paquete `main`) que describa el propósito del helper en `internal/tools/scansummary/doc.go`

---

## Phase 2: Foundational (Blocking Prerequisites)

**Purpose**: utilidades de shell compartidas, menú nuevo y objetivos `make` que llaman a los scripts. Bloquea US1, US2 y US3.

- [X] T003 Crear `scripts/lib/common.sh` (POSIX sh, sin bashismos) con funciones reutilizables:
  - `fmt_duration <segundos>`: imprime `0s`, `45s`, `2m14s`, `1h03m`.
  - `is_root`: verdadero si `id -u` es 0.
  - `have <cmd>`: busca en `PATH` y en `$(go env GOPATH)/bin`.
  - `gobin_path`: antepone `$(go env GOPATH)/bin` a `PATH`.
  - `die <mensaje> <acción>`: imprime `Error: <mensaje>` y `Action: <acción>` en inglés y sale con 1.
  - `repo_root`: hace `cd` a `$SA_PKG_ROOT` si está definida (lo usan las pruebas para trabajar en un directorio temporal); si no, a la raíz del repositorio según la ruta del script. Todas las rutas `dist/`, `keys/` y `bin/` de los scripts son relativas a ese directorio.
- [X] T004 Reescribir `scripts/menu.sh` según `specs/002-simplified-menu/contracts/menu-and-targets.md`, sección "Menú":
  - encabezado `server-analytic`;
  - opciones `1) Build package for servers` (→ `$MAKE_CMD package`), `2) Scan this machine` (→ `$MAKE_CMD analyze`) y `0) Exit`;
  - línea `  Advanced targets: make help`;
  - prompt `Choose an option: `;
  - opción inválida → `Invalid option '<x>'. Choose 1, 2 or 0.`;
  - pausa `Press Enter to return to the menu…`;
  - EOF → salir con código 0;
  - aceptar también `q`/`exit` como `0`.
- [X] T005 En `Makefile`:
  - agregar los objetivos `package` (`## Build the signed, validated server package (one step)` → `@sh scripts/package.sh`) y `analyze` (`## Scan this machine (build + database + scan + summary)` → `@sh scripts/analyze.sh`);
  - convertir `paquete` en alias (`paquete: package`) con descripción `## Alias of package`;
  - quitar el objetivo `_paquete`;
  - agregar `package analyze` a `.PHONY`;
  - mantener sin cambios `build`, `build-all`, `build-legacy`, `test`, `test-integration`, `lint`, `vuln-check`, `verify-nonet`, `validate`, `validate-legacy`, `scan`, `report`, `guide`, `fleet`, `db-build`, `dist`, `release` y `clean` (FR-010);
  - exportar `GO`, `GO_LEGACY`, `VERSION`, `RUNTIME`, `DB_SOURCES` y `DB_MAX_AGE_DAYS ?= 7` a los scripts.
- [X] T006 Actualizar el objetivo `tools` en `Makefile` para que también instale `github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@latest` y `golang.org/dl/go1.20.14@latest`, seguido de `$(GOPATH)/bin/go1.20.14 download`. Cambiar su descripción a `## Install validation and packaging tools`

**Checkpoint**:
- `printf '0\n' | make` muestra el menú de 2 opciones;
- `make help` lista todos los objetivos;
- `make package` y `make analyze` existen, aunque sus scripts todavía no hagan nada.

---

## Phase 3: User Story 1 - Preparar el paquete con una sola opción (Priority: P1) 🎯 MVP

**Goal**: `make package` hace llaves → base → validación → compilación → firma → zip sin preguntar nada, y termina con un resumen por etapa en inglés. Si falla una etapa, no hay zip nuevo.

**Independent Test**: escenarios 2, 3, 4, 5 y 6 de `specs/002-simplified-menu/quickstart.md`.

### Tests for User Story 1

- [X] T007 [P] [US1] Escribir `dbbuilder/sign_test.go`:
  - generar llaves temporales con `vulndb.GenerateKey`;
  - ejecutar el comando `sign` sobre un archivo de prueba;
  - verificar la firma con `vulndb.VerifySignature`;
  - verificar que falla con una llave inexistente;
  - verificar que no sobrescribe un `.minisig` existente sin `--force` y que sí lo hace con `--force`.
- [X] T008 [P] [US1] Escribir `tests/package/package_test.sh` (POSIX sh). Debe ejecutar `scripts/package.sh` con `SA_PKG_ROOT=<directorio temporal creado con mktemp -d>`, para no tocar `dist/` ni `keys/` del repositorio aunque la prueba corra dentro de un `make package` real, con cada etapa reemplazada por las variables `SA_STAGE_CMD_keys`, `SA_STAGE_CMD_database`, `SA_STAGE_CMD_validate`, `SA_STAGE_CMD_build`, `SA_STAGE_CMD_sign` y `SA_STAGE_CMD_zip` (comandos simulados que terminan bien o mal), y verificar:
  1. el orden de las líneas `[n/6]`;
  2. que una etapa `validate` fallida deja `build`, `sign` y `zip` sin ejecutar, imprime `Action:` y `No package was created`, y sale con 1;
  3. que el zip previo queda idéntico (`cmp`) y que no queda ningún `*.tmp`;
  4. que con SIGINT enviado durante una etapa simulada con `sleep` se imprime `INTERRUPTED` y se sale con 130;
  5. que con todo `OK` aparecen `Package ready:` y la línea `On each server: …`;
  5b. que ningún archivo de `dist/` del repositorio real cambió de fecha de modificación durante la prueba;
  6. que no aparece ninguna palabra de una lista de control en español (`Error de`, `Listo`, `Paquete`, `servidor`, `AVISO`) en la salida.
- [X] T009 [US1] Crear `tests/package/package_test.go` (paquete `package_test`), que ejecuta `sh package_test.sh` con `exec.Command`, falla si el código de salida no es 0 y se omite en Windows

### Implementation for User Story 1

- [X] T010 [P] [US1] Agregar el subcomando `sign` en `dbbuilder/cli.go` según `contracts/menu-and-targets.md`:
  - sintaxis `server-analytic-db sign --key <archivo.key> [--force] <archivo>`;
  - lee el archivo, firma con `vulndb.Sign(key, data, "server-analytic release")` y escribe `<archivo>.minisig` con permisos 0644;
  - mensajes de error en inglés;
  - registrarlo en el comando raíz.
- [X] T011 [US1] Crear `scripts/package.sh`, la estructura del orquestador. Usa `scripts/lib/common.sh` e implementa la entidad Stage de `data-model.md`:
  - etapas `keys`, `database`, `validate`, `build`, `sign` y `zip`, en ese orden fijo;
  - estados `PENDING` → `RUNNING` → `OK` | `WARN` | `SKIPPED` | `FAILED` | `INTERRUPTED`, donde solo `OK`, `WARN` y `SKIPPED` permiten seguir;
  - una función `run_stage <id> <n>` que redirige toda la salida a `dist/logs/<id>.log` (se sobrescribe en cada corrida), mide la duración e imprime `[n/6] <Name> .... <STATUS>  (<dur>) <note>` con la etiqueta alineada a 16 columnas;
  - para cada etapa, si existe `SA_STAGE_CMD_<id>`, ejecutar ese comando en lugar de la función real (lo usa T008);
  - en `FAILED`: imprimir `note`, `Action: <action>`, las últimas 20 líneas del log con indentación y `No package was created. The previous package (if any) is unchanged.`, y salir con 1;
  - llamar a `repo_root` al inicio (respeta `SA_PKG_ROOT`, ver T003);
  - un `trap 'on_interrupt' INT TERM` que borra `dist/server-analytic.tmp` y `dist/*.zip.tmp` (relativos a ese directorio), marca la etapa actual como `INTERRUPTED`, imprime el resumen parcial y sale con 130;
  - al final, si todo terminó bien, imprimir el Package Summary de `data-model.md`: `Package ready: <zip_path> (<zip_size>)`, `On each server: unzip, then run  sudo ./run.sh   (Windows: run.bat as Administrator)`, `Full logs: dist/logs/` y, si `keys_created`, el aviso `New signing keys were created. Packages built before today keep working with their own database; new databases only work with this new package. Back up keys/*.key.`
- [X] T012 [US1] En `scripts/package.sh`, implementar la etapa `keys` (research R10):
  - compilar `bin/server-analytic-db` si falta (`CGO_ENABLED=0 $GO build -trimpath -o bin/server-analytic-db ./cmd/server-analytic-db`);
  - para cada par, `keys/sa-db` y `keys/sa-release`: si falta la `.key`, ejecutar `bin/server-analytic-db keygen --out <prefijo>` y marcar `keys_created=1`;
  - si existe la `.key` y falta la `.pub`, terminar en `FAILED` con la acción `Restore keys/<name>.pub from your backup. Do not delete <name>.key.`;
  - note `reused` o `created`;
  - exportar `SA_DB_PUBKEY="$(tail -1 keys/sa-db.pub)"` para las etapas siguientes.
- [X] T013 [US1] En `scripts/package.sh`, implementar la etapa `database` (research R2 y R3):
  1. si `dist/db/latest.sadb` no existe o tiene más de `DB_MAX_AGE_DAYS` días (`find dist/db/latest.sadb -mtime +$((DB_MAX_AGE_DAYS-1))`), reconstruirla con `bin/server-analytic-db build --sources "$DB_SOURCES" --out dist/db/latest.sadb.tmp --key keys/sa-db.key` y luego `mv` a `latest.sadb`;
  2. si la reconstrucción falla y hay una base anterior, usarla, terminar en `WARN` con note `rebuild failed, using previous database (<N> days old)`;
  3. si falla y no hay base, terminar en `FAILED` con la acción `Connect this machine to the internet and choose option 1 again.`;
  4. extraer del log la lista de fuentes fallidas, a partir de la línea que imprime el builder en `dbbuilder/cli.go:92`, exactamente `AVISO: la base se construyó SIN estas fuentes: <a>, <b>`, con `sed -n 's/^.*SIN estas fuentes: //p' dist/logs/database.log | tail -1`; si la lista no está vacía, terminar en `WARN` con note `<k> sources unavailable: <lista>`;
  5. compilar `bin/server-analytic` con `SA_DB_PUBKEY` (`$MAKE build`) e importar la base en un directorio de datos propio (`bin/server-analytic --data-dir dist/.work/data db import dist/db/latest.sadb`; el flag global `--data-dir` está en `internal/cli/root.go:105`);
  6. exportar `KEV_JSON=$PWD/dist/.work/data/vulndb/active/kev.json`;
  7. note `reused (<N> days old)` o `rebuilt`.
- [X] T014 [US1] Cerrar el hueco del Principio VII para el flavor legacy en el objetivo `validate-legacy` del `Makefile`. Después de `vet`, agregar:
  - `cd legacy && GOTOOLCHAIN=local PATH="$$($(GO_LEGACY) env GOROOT)/bin:$$PATH" staticcheck ./...`;
  - `cd legacy && GOTOOLCHAIN=local PATH="$$($(GO_LEGACY) env GOROOT)/bin:$$PATH" gosec -quiet -severity high -confidence medium ./...`.

  Ambos deben fallar el objetivo si encuentran hallazgos. Si `staticcheck` (compilado con Go 1.27) no puede cargar el módulo con el toolchain 1.20, instalar en `$(go env GOPATH)/bin/staticcheck-legacy` la última versión de staticcheck que soporte Go 1.20 (`honnef.co/go/tools/cmd/staticcheck@2023.1.7`, compilada con `$(GO_LEGACY)`), usarla aquí y agregar esa instalación al objetivo `tools` (T006). Actualizar la descripción `##` de `validate-legacy` y la sección "Flavor legacy" de `docs/ARQUITECTURA.md`. Si aparecen hallazgos reales en `legacy/`, corregirlos o justificarlos con `//nolint:<regla> // motivo`, igual que en el flavor main (ver la tabla de excepciones de `docs/ARQUITECTURA.md`)
- [X] T015 [US1] En `scripts/package.sh`, implementar la etapa `validate` (research R4 y R6).
  1. **Herramientas**: con `have`, si falta `staticcheck`, `govulncheck`, `golangci-lint`, `cyclonedx-gomod` o `$GO_LEGACY`, ejecutar `$MAKE tools`. Si después sigue faltando alguna, terminar en `FAILED` con la acción `Install it manually: <comando go install correspondiente>`.
  2. **Hash de fuentes**: calcularlo con `find . -path ./dist -prune -o -path ./bin -prune -o \( -name '*.go' -o -name go.mod -o -name go.sum \) -print` más `legacy/`, `schemas/`, `internal/rules/` y `Makefile`, ordenado con `sort`. Al contenido se le agrega la salida de `$GO version`, `$GO_LEGACY version`, `staticcheck -version`, `golangci-lint version` y `gosec -version`, para que un cambio de toolchain o de analizador invalide el sello. Todo se pasa por `sha256sum`/`shasum -a 256`.
  3. **Sello**: si el hash coincide con `dist/.state/validated` y `FORCE_VALIDATE` no es 1, omitir `test`, `lint` y `verify-nonet` (note `tests unchanged`). Omitir también `test-integration` solo si el sello tiene la marca `+integration`.
  4. **Siempre**: ejecutar `$MAKE vuln-check` y `$MAKE validate-legacy KEV_JSON="$KEV_JSON"`. Este último incluye staticcheck y gosec sobre `legacy/` (ver la tarea anterior).
  5. **Integración**: ejecutar `$MAKE test-integration` solo si `docker info` o `podman info` responde (`RUNTIME` según cuál). Si no responde, la subetapa queda en `SKIPPED` con note `integration tests skipped: no container runtime`.
  6. **Lint estricto**: dentro del paquete, `lint` debe fallar si falta golangci-lint. Pasar `LINT_STRICT=1` y hacer que el objetivo `lint` del `Makefile` salga con 1 cuando `LINT_STRICT=1` y no encuentre `staticcheck` o `golangci-lint`.
  7. **Acciones por causa**: si falla `validate-legacy`, la acción es `Review and re-sign legacy/SECURITY-TRIAGE.md (see the reason above), then choose option 1 again.`; si falla otra subetapa, `Fix the error shown above (details in dist/logs/validate.log), then choose option 1 again.`; en ambos casos, mostrar como note la primera línea `FALLO`/`FAIL`/`---` relevante del log.
  8. **Escribir el sello** solo si todo terminó en `OK`: `<hash> <fecha ISO>[ +integration]`.
- [X] T016 [US1] En `scripts/package.sh`, implementar la etapa `build`:
  - ejecutar `$MAKE build-all SA_DB_PUBKEY="$SA_DB_PUBKEY"`;
  - compilar los 5 binarios legacy con el bucle de la receta anterior de `_paquete` (`GOTOOLCHAIN=local`, `-X main.trustedPubKey`), que se mueve aquí;
  - verificar que existen 10 binarios `dist/bin/server-analytic_*` y 5 `dist/bin/server-analytic-legacy_*`; si no, `FAILED` con la acción `Check dist/logs/build.log; usually a missing Go toolchain.`;
  - note `10 main + 5 legacy binaries`.
- [X] T017 [US1] En `scripts/package.sh`, implementar la etapa `sign` y el staging según `contracts/package-layout.md`:
  1. vaciar y crear `dist/server-analytic.tmp/{bin,base,sbom}`;
  2. copiar los binarios main y legacy, `dist/db/latest.sadb`, `package/run.sh`, `package/run.bat` y `package/README.txt`, y copiar `keys/sa-release.pub` como `release.pub`;
  3. hacer `chmod +x` de `run.sh` y `bin/*`;
  4. generar un SBOM por binario con `cyclonedx-gomod bin -json -output sbom/<binario>.cdx.json bin/<binario>`;
  5. generar `SHA256SUMS` de `bin/* base/* sbom/*`;
  6. firmar con `bin/server-analytic-db sign --key keys/sa-release.key SHA256SUMS`;
  7. note `SHA256SUMS signed, <n> SBOMs`.
- [X] T018 [US1] En `scripts/package.sh`, implementar la etapa `zip` (research R9):
  1. si `find dist/server-analytic.tmp -name '*.key'` devuelve algo, terminar en `FAILED` con note `private key found in package`;
  2. si falta `zip`, terminar en `FAILED` con la acción `Install zip (apt install zip / dnf install zip / brew install zip).`;
  3. renombrar el staging a `dist/server-analytic` (borrar antes el anterior);
  4. crear `dist/server-analytic-$VERSION.zip.tmp` desde `dist/`;
  5. hacer `mv` al nombre final;
  6. calcular el tamaño con `du -h`.
- [X] T019 [P] [US1] Renombrar `package/ejecutar.sh` → `package/run.sh` y traducir todos sus mensajes al inglés según la tabla de `contracts/package-layout.md`. Cambiar la carpeta de reportes `reportes/` → `reports/` y la sugerencia `sudo ./ejecutar.sh` → `sudo ./run.sh`. Conservar la detección de SO, arquitectura y legacy, y la carpeta alternativa
- [X] T020 [P] [US1] Renombrar `package/ejecutar.bat` → `package/run.bat`, con mensajes en inglés según `contracts/package-layout.md`, carpeta `reports\` y finales de línea CRLF (verificar con `file package/run.bat`)
- [X] T021 [P] [US1] Reemplazar `package/LEEME.txt` por `package/README.txt` (CRLF, inglés). Contenido:
  - qué hace la herramienta (read-only, no network);
  - cómo ejecutarla en Linux/macOS (`sudo ./run.sh`) y en Windows (`run.bat` → Run as administrator);
  - dónde queda el reporte;
  - cómo verificar la integridad (`sha256sum -c SHA256SUMS`; opcional `minisign -Vm SHA256SUMS -p release.pub`);
  - que no hay nada que instalar ni llaves que manejar.

  Borrar `package/LEEME.txt`.

**Checkpoint**: `sh tests/package/package_test.sh` pasa, `go test ./dbbuilder/ ./tests/package/` pasa y `make package` genera un zip real con 15 binarios, 15 SBOM, `SHA256SUMS.minisig` y ninguna llave privada.

---

## Phase 4: User Story 2 - Analizar con una sola opción (Priority: P1)

**Goal**: `make analyze` compila si hace falta, importa la base, analiza este equipo y cierra con un resumen en inglés.

**Independent Test**: escenario 7 de `specs/002-simplified-menu/quickstart.md`.

### Tests for User Story 2

- [X] T022 [P] [US2] Escribir `internal/tools/scansummary/main_test.go`. Con un `report.json` de fixture (reutilizar uno válido de `testdata/` o generarlo con los campos mínimos del esquema), verificar que la salida es exactamente la de `data-model.md` "Scan Summary":
  - `Scan finished (status: <status>)`;
  - `  Critical N · High N · Medium N · Low N · Info N`;
  - `  Report: <dir>/report.html`.

  Verificar también que con un archivo inexistente sale con 1 y el mensaje `cannot read report: …`.

### Implementation for User Story 2

- [X] T023 [US2] Implementar `internal/tools/scansummary/main.go`:
  - uso: `scansummary <ruta a report.json o a un directorio de salida>`;
  - si recibe un directorio, toma el `*/report.json` más reciente por fecha de modificación;
  - lee solo `status` y `summary.by_severity` con `encoding/json`, sin escribir ningún archivo (compatible con `outfscheck`);
  - imprime en inglés.
- [X] T024 [US2] Crear `scripts/analyze.sh` (POSIX sh, usa `scripts/lib/common.sh`) según `contracts/menu-and-targets.md`, sección `make analyze`:
  1. `SA_DB_PUBKEY` desde `keys/sa-db.pub` si existe;
  2. `$MAKE build` con salida a `dist/logs/analyze-build.log`; si falla, `die` con la acción `Check dist/logs/analyze-build.log`;
  3. si existe `dist/db/latest.sadb` y `keys/sa-db.pub`, ejecutar `bin/server-analytic db import dist/db/latest.sadb` (silenciar la salida y avisar en inglés solo si falla); si no, imprimir `No vulnerability database yet: run option 1 first. Scanning without CVE matching.`;
  4. si no `is_root`, imprimir `Not running as root: some checks will be skipped. For a full scan run: sudo ./bin/server-analytic scan`;
  5. ejecutar `bin/server-analytic scan --output-dir "$OUT_DIR"` en primer plano, con las incidencias en vivo;
  6. guardar el código de salida, ejecutar `$GO run ./internal/tools/scansummary "$OUT_DIR"` y salir con el código del análisis (0-4).
- [X] T025 [US2] Verificar que `OUT_DIR` (por defecto `server-analytic-out`) se exporta desde el `Makefile` al objetivo `analyze`, y que un análisis sin base (mover temporalmente `dist/db/latest.sadb`) muestra el aviso y termina con el resumen

**Checkpoint**: `printf '2\n\n0\n' | make` corre el análisis y termina con `Scan finished`, los contadores y la ruta del reporte.

---

## Phase 5: User Story 3 - Opciones avanzadas fuera de la vista (Priority: P3)

**Goal**: los objetivos individuales siguen funcionando y se pueden descubrir con `make help`.

**Independent Test**: escenario 9 de `specs/002-simplified-menu/quickstart.md`.

- [X] T026 [US3] Revisar las descripciones `##` de `Makefile` para que `make help` liste `package` y `analyze` primero (moverlos al principio del archivo, después de las variables) y agregue al final una línea: `@echo "Main menu: make  (1 = package, 2 = analyze)"`
- [X] T027 [P] [US3] Agregar al inicio de la sección "Menú interactivo" de `specs/001-server-security-scanner/contracts/makefile.md` una nota: `> Reemplazado por specs/002-simplified-menu/contracts/menu-and-targets.md (menú de 2 opciones). La tabla de objetivos no interactivos sigue vigente; se agregan package, analyze y sign.`
- [X] T028 [US3] Ejecutar `make help`, `make -n test`, `make -n lint`, `make -n build-all`, `make -n scan`, `make -n release`, `make -n clean` y `make -n paquete`, y confirmar que existen y que `paquete` invoca `package`. Dejar la evidencia en `specs/002-simplified-menu/validation.md`

---

## Phase 6: Polish & Cross-Cutting Concerns

- [X] T029 [P] Reescribir la sección "Uso rápido" de `docs/USO.md` (en español, FR-014) con los 2 flujos:
  - `make` → opción 1 en la estación;
  - copiar el zip y ejecutar `sudo ./run.sh` / `run.bat` en cada servidor;
  - `make` → opción 2 para analizar la estación.

  Reemplazar las menciones a `ejecutar.sh`, `ejecutar.bat`, `LEEME.txt` y `reportes/`. Mover las secciones 2, 9 y la nota de llaves a un apartado "Opciones avanzadas", y agregar un párrafo de 3 líneas sobre las dos llaves (base y release) que se crean solas.
- [X] T030 [P] Actualizar `README.md`, sección de inicio rápido: 2 opciones del menú, nombres `run.sh`/`run.bat` y `make help` para lo avanzado
- [X] T031 [P] Actualizar `docs/ARQUITECTURA.md` con una subsección breve "Empaquetado" que describa:
  - las 6 etapas de `scripts/package.sh`;
  - el sello de validación (qué se reutiliza y qué se ejecuta siempre);
  - las dos llaves.
- [X] T032 Ejecutar `make lint` y `go test ./...` y confirmar que `outfscheck` acepta `internal/tools/scansummary` y el subcomando `sign` (si `outfscheck` señala `dbbuilder`, aplicar la misma exclusión que ya tiene `keygen`)
- [X] T033 Ejecutar los escenarios 1-9 de `specs/002-simplified-menu/quickstart.md` y registrar el resultado de cada uno (PASA/PARCIAL/FALLA con evidencia) en `specs/002-simplified-menu/validation.md`. El escenario 2 se ejecuta en un clon limpio en `/tmp/sa-clean`, el 4 con el archivo sembrado `internal/cli/zz_seed.go` (borrarlo al terminar) y el 8 en un contenedor `--network none`
- [X] T034 Verificar SC-007: ejecutar `grep -nE '[áéíóúñ¿¡]|Listo|Error de|AVISO|servidor' scripts/package.sh scripts/analyze.sh scripts/menu.sh scripts/lib/common.sh package/run.sh package/run.bat package/README.txt` y confirmar que solo aparecen comentarios (líneas que empiezan con `#` o `REM`). Traducir cualquier mensaje restante
- [X] T035 Borrar los artefactos viejos `dist/server-analytic-dev.zip` y `dist/prueba/` solo después de que `make package` genere el nuevo zip; antes, listar el contenido de `dist/prueba/` para confirmar que es material de prueba

---

## Dependencies & Execution Order

### Phase Dependencies

- **Setup (Phase 1)**: sin dependencias.
- **Foundational (Phase 2)**: depende de Setup. Bloquea todas las historias.
- **US1 (Phase 3)** y **US2 (Phase 4)**: dependen solo de Foundational. Son independientes entre sí, pero US2 aprovecha la base y las llaves que genera US1. Sin ellas, US2 analiza sin base y lo avisa.
- **US3 (Phase 5)**: depende de Foundational. T028 conviene hacerlo después de US1, porque verifica el alias `paquete`.
- **Polish (Phase 6)**: después de US1, US2 y US3.

### Within User Story 1

- T007 → T010 (sign: prueba antes que implementación).
- T008 y T009 → T011 (prueba del orquestador antes de su estructura).
- T011 → T012 → T013 → T015 → T016 → T017 → T018: el mismo archivo, `scripts/package.sh`, así que van en secuencia.
- T014 (`Makefile`, `validate-legacy` con staticcheck y gosec) → T015: la etapa `validate` usa ese objetivo. T014 se puede hacer en paralelo con T010-T013.
- T019, T020 y T021 (archivos de `package/`) en paralelo entre sí y con T010-T018. T017 los necesita para copiarlos.

### Within User Story 2

- T022 → T023 → T024 → T025.

### Parallel Opportunities

- T002 en paralelo con T001.
- En US1: T007, T008, T014, T019, T020 y T021 a la vez. Luego T010 en paralelo con T011.
- US2 completa (T022-T025) en paralelo con US1 si se trabaja de a dos.
- Polish: T029, T030 y T031 en paralelo.

## Parallel Example: User Story 1

```text
# Primero, en paralelo:
T007 dbbuilder/sign_test.go
T008 tests/package/package_test.sh
T019 package/run.sh
T020 package/run.bat
T021 package/README.txt
T014 Makefile (validate-legacy: staticcheck + gosec)
# Después:
T010 dbbuilder/cli.go (sign)  ‖  T011…T018 scripts/package.sh (secuencial)
```

## Parallel Example: User Story 2

```text
T022 internal/tools/scansummary/main_test.go
→ T023 internal/tools/scansummary/main.go
→ T024 scripts/analyze.sh
```

## Implementation Strategy

### MVP (User Story 1)

1. Phase 1 + Phase 2: el menú nuevo ya visible.
2. Phase 3: `make package` completo.
3. **Validar**: escenarios 2-6 del quickstart. Con esto ya se puede distribuir a los 200 servidores.

### Entrega incremental

1. MVP (US1) → zip firmado y validado con una opción.
2. US2 → opción 2 operativa en la estación.
3. US3 + Polish → documentación, verificación de idioma y limpieza.
