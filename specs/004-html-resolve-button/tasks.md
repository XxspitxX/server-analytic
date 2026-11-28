---
description: "Task list for 004-html-resolve-button"
---

# Tasks: Botón "Resolver" en el reporte HTML

**Input**: Design documents from `/specs/004-html-resolve-button/`

**Prerequisites**: plan.md, spec.md, research.md, data-model.md, contracts/cli-link.md, quickstart.md

**Tests**: incluidos. La constitución v2.1.1 exige validar la forma exacta del enlace,
mantener las salvaguardas de Apply y que la integración de escritorio sea explícita y
reversible (I, III y VII).

**Organization**:
- US1b (registrar el enlace) es prerrequisito de la prueba de extremo a extremo de US1 (clic →
  terminal → vista).
- US2 (otro equipo) y US3 (sin escritorio / copiar) completan el comportamiento.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: se puede hacer en paralelo (archivos distintos y sin dependencias pendientes).
- **[Story]**: US1, US1b, US2 o US3, según spec.md.
- Mensajes de terminal y de CLI en inglés (flujo `fix`). Texto del HTML en español.

---

## Phase 1: Setup

- [X] T001 Crear `internal/desktop/doc.go`. Debe explicar que es el único paquete que toca la configuración del escritorio (constitución III, "Integraciones de escritorio"), que el enlace tiene la forma exacta `server-analytic://fix/<FIX-ID>?host=<host_id>` (I, 2.1.1) y que el análisis nunca lo importa. Crear `internal/desktop/desktop_other.go` (`//go:build !linux`) con stubs de `Register`, `Unregister`, `OpenTerminal` y `HandleLink` que devuelven `ErrUnsupported` ("Resolve links are only available on Linux for now.")

---

## Phase 2: Foundational (Blocking Prerequisites)

- [X] T002 [P] Escribir `internal/desktop/link_test.go` → `TestParseLink`:
  - **acepta** `server-analytic://fix/FIX-3A9C1E?host=<64 hex>` y la variante con `/` antes de `?`;
  - **rechaza**:
    - otros esquemas (`http://`, `file://`, `server-analytics://`);
    - otra ruta (`/apply/`);
    - un ID en minúsculas o de 5/7 caracteres;
    - un host de 63/65 caracteres o en mayúsculas;
    - parámetros extra (`&x=1`);
    - fragmentos (`#a`);
    - `;`, `$()`, espacios, `%0a`, `%20`, `\n`;
    - una cadena vacía;
    - más de 200 caracteres.
- [X] T003 Implementar `internal/desktop/link.go`: `ParseLink(raw string) (fixID, hostID string, err error)` con la regex exacta `^server-analytic://fix/(FIX-[0-9A-F]{6})/?\?host=([0-9a-f]{64})$` y un largo máximo de 200 caracteres. Sin decodificar `%` ni normalizar mayúsculas. Este archivo es independiente de la plataforma (sin build tag)
- [X] T004 Agregar `internal/desktop` a la lista `allowed` de `internal/tools/outfscheck/analyzer.go`, con el comentario `// Constitución III (v2.1): integraciones de escritorio explícitas y reversibles (enlace Resolver)`. Agregar en `internal/tools/outfscheck/testdata/src/server-analytic/internal/desktop/ok.go` un fixture que escribe un archivo y debe quedar sin diagnóstico. Sumarlo a la lista de `analysistest.Run` en `internal/tools/outfscheck/analyzer_test.go`
- [X] T005 [P] Ampliar `tests/nonet/apply_imports_test.go` con `TestScanDoesNotImportDesktop`:
  - solo `internal/cli/fix_link.go` importa `server-analytic/internal/desktop`;
  - los paquetes del análisis (los de `scanPkgs`) no dependen de él;
  - `internal/desktop` no importa `net/http`, `net/rpc`, `crypto/tls` ni `net/smtp`.

**Checkpoint**: `go test ./internal/desktop/ ./internal/tools/outfscheck/ ./tests/nonet/` pasa.

---

## Phase 3: User Story 1b - Registrar y quitar el enlace (Priority: P1)

**Goal**: `fix --register-link` / `--unregister-link`: explícito, solo para el usuario actual y
reversible byte a byte (FR-012).

**Independent Test**: escenario 2 de `specs/004-html-resolve-button/quickstart.md`.

- [X] T006 [P] [US1b] Escribir `internal/desktop/register_test.go`, con un `HOME` temporal y `XDG_CONFIG_HOME` / `XDG_DATA_HOME` / `XDG_CACHE_HOME` inyectados. Casos:
  1. **Sin `mimeapps.list` previo**: se crean el `.desktop`, `mimeapps.list` (con `[Default Applications]` y la línea `x-scheme-handler/server-analytic=server-analytic-fix.desktop;`) y `link-registration.json` (0600). Al quitar el registro, el árbol queda vacío, igual que antes.
  2. **Con `mimeapps.list` previo** con otras secciones y líneas: se agrega solo la línea, en `[Default Applications]` (o se crea la sección). Al quitar el registro, el archivo es idéntico byte a byte al original.
  3. **Con una línea previa** `x-scheme-handler/server-analytic=otra.desktop;`: se reemplaza y se guarda en `previous_line`; al quitar el registro, se restaura.
  4. **Registrar dos veces**: no se duplica la línea; el `.desktop` se actualiza.
  5. **Cita del `Exec`**: rutas con espacios, `"`, `$`, `` ` `` y `\` quedan citadas según la especificación Desktop Entry; rutas con `\n` se rechazan.
  6. **Contenido del `.desktop`**: tiene `Type=Application`, `NoDisplay=true`, `Terminal=false` y `MimeType=x-scheme-handler/server-analytic;`.
  7. **Quitar sin registro**: no falla y no toca nada.
- [X] T007 [US1b] Implementar `internal/desktop/register_linux.go` (`//go:build linux`):
  - `Register(o RegisterOptions) (Result, error)`. `RegisterOptions` lleva `Exe`, `OutputDir`, `DataDir` y `Home`/`XDG` inyectables. `Result` lleva `Created` y `Updated` (para imprimir).
  - `Unregister(o) (Result, error)`.
  - Rutas: `$XDG_DATA_HOME/applications/server-analytic-fix.desktop` (por defecto `~/.local/share/...`), `$XDG_CONFIG_HOME/mimeapps.list` y `$XDG_DATA_HOME/server-analytic/link-registration.json`.
  - Escritura con `outfs.New(appsDir, configDir, stateDir)`.
  - Edición de `mimeapps.list` sin librerías: leer líneas, ubicar o crear `[Default Applications]` y agregar o reemplazar solo la línea del esquema, conservando el resto byte a byte.
  - Guardar los campos de `data-model.md` "LinkRegistration": `created_files`, `mimeapps_path`, `added_line`, `mimeapps_existed`, `previous_line`, `exec` y `registered_at`.
- [X] T008 [US1b] Implementar en `internal/cli/fix_link.go` los flags `--register-link` y `--unregister-link` del subcomando `fix` (registrarlos en `internal/cli/fix.go`):
  - como root (`os.Geteuid()==0`) imprimir `Run without sudo: the link is registered for your desktop user.` y salir con 10;
  - el `Exec` usa la ruta absoluta de `os.Executable()` y los `--output-dir` / `--data-dir` absolutos actuales;
  - salida según `contracts/cli-link.md` (`Registered…`, `Created: …`, `Updated: … (+1 line)`, `To remove: …`; `Removed: …`; `No link registered for <user>.`).
- [X] T009 [P] [US1b] En `package/run.sh`, aceptar `./run.sh fix --register-link` y `./run.sh fix --unregister-link`. Deben ejecutarse sin `sudo`, pasar `--output-dir "$OUT" --data-dir "$DATA"` y no exigir root. En `package/README.txt` (CRLF, inglés), agregar a "FIXING PROBLEMS" la subsección `ONE-CLICK RESOLVE (Linux desktop)`

**Checkpoint**: el registro y la baja funcionan y son exactos.

---

## Phase 4: User Story 1 - Resolver desde el reporte con un clic (Priority: P1) 🎯 MVP

**Goal**: el clic en **Resolver** abre una terminal con la vista de esa solución. Apply sigue
exigiendo la confirmación escrita (FR-002, FR-003, FR-009, FR-011).

**Independent Test**: escenarios 3 y 5 de `specs/004-html-resolve-button/quickstart.md`.

### Tests for User Story 1

- [X] T010 [P] [US1] Escribir `internal/desktop/terminal_test.go`:
  - selección de terminal en el orden de research R3, con rutas falsas inyectadas (`x-terminal-emulator -e`, `gnome-terminal --`, `konsole -e`, `xfce4-terminal -x`, `kitty`, `alacritty -e`, `xterm -e`);
  - `SA_TERMINAL="<ruta absoluta> <flag>"` tiene prioridad; una ruta relativa se rechaza;
  - el argv armado es `[term, flag, exe, "fix", "--link-session", FIX, HOST, "--output-dir", D, "--data-dir", D]`, sin shell;
  - sin terminal disponible devuelve `ErrNoTerminal`.
- [X] T011 [P] [US1] Escribir `internal/report/resolve_button_test.go`:
  - con un reporte Linux con `fix_plan`, el HTML tiene `>Resolver<`, `data-fix-command` y `data-fix-link="server-analytic://fix/FIX-…?host=<host_id del reporte>"`;
  - el JS navega a `data-fix-link` después de copiar;
  - siguen sin aparecer `fetch(`, `XMLHttpRequest`, `<form` ni URLs `http://localhost`.

### Implementation for User Story 1

- [X] T012 [US1] Implementar `internal/desktop/terminal_linux.go`:
  - `FindTerminal(look func(string)(string,error), getenv func(string)string) (argv0, flag string, err error)`;
  - `OpenTerminal(exe, fixID, hostID, outDir, dataDir string) error`: arma el argv de T010 y lo lanza con `exec.Command` (sin esperar), con el entorno del escritorio (`DISPLAY`, `WAYLAND_DISPLAY`, `XDG_RUNTIME_DIR`, `DBUS_SESSION_BUS_ADDRESS`, `HOME`, `PATH`, `LANG`);
  - sin terminal: `notify-send "server-analytic" "No terminal found: run sudo ./run.sh fix <ID>"` si existe, y una línea en `$XDG_CACHE_HOME/server-analytic/link.log` (FR-013).
- [X] T013 [US1] Implementar en `internal/cli/fix_link.go` el flag `--from-link <url>`: `desktop.ParseLink`. Si es inválido, agregar `<fecha> rejected <url escapada con %q>` a `link.log` y salir con 10 sin abrir nada. Si es válido, `desktop.OpenTerminal(...)` con el ejecutable propio
- [X] T014 [US1] Implementar en `internal/cli/fix_link.go` el flag interno `--link-session <FIX-ID> <host_id>`:
  1. revalidar ambos con la misma regex;
  2. comparar con `platform.Detect(sysfs.Host()).HostID` (si no coincide, ver T018);
  3. tomar un candado `O_CREATE|O_EXCL` en `$XDG_RUNTIME_DIR/server-analytic-fix-<ID>.lock` (o `/tmp`), borrarlo al salir y, si existe, mostrar `This fix is already open in another window.`;
  4. si no es root, ejecutar `sudo <exe> fix <ID> --output-dir D --data-dir D --wait` con `exec.Command` y stdin/stdout/stderr heredados; si es root, ejecutar el `fix` en el mismo proceso;
  5. siempre terminar con `Press Enter to close`.
- [X] T015 [US1] Agregar a `internal/cli/fix.go` el flag `--wait`: al terminar (vista, Apply o error), imprimir `Press Enter to close` y leer una línea de stdin. Los códigos de salida no cambian
- [X] T016 [US1] En `internal/report/html.go`, agregar el helper `fixLink(fix rs.Fix, r *rs.Report) string`: devuelve `server-analytic://fix/<ID>?host=<host_id>` solo si `r.Host.OSFamily=="linux"`, `r.Tool.Flavor!="legacy"`, `fix.FixCommand!=""` y la solución no es "vigilar" (`fix.Key=="pkg-unfixed"`). En los demás casos devuelve "". En `internal/report/templates/report.html.tmpl`:
  - el botón pasa a `Resolver`, con `data-fix-link` cuando corresponde;
  - el JS copia `data-fix-command` y, si hay `data-fix-link`, hace `location.href = link`;
  - muestra el aviso de `contracts/cli-link.md` debajo del botón.
- [X] T017 [US1] Escribir la prueba de integración `TestResolveLink` en `tests/integration/resolve_link_test.go`, con Debian 12, el usuario root del contenedor y `HOME=/root`:
  1. sembrar EICAR y analizar;
  2. `fix --register-link` como usuario sin privilegios (crear `useradd tester`; registrar con `su tester`), y verificar los archivos;
  3. con `SA_TERMINAL="/usr/local/bin/fake-term -e"` (un script que ejecuta su argv con `script -qec` y la entrada de prueba), invocar el `Exec` del `.desktop` con un enlace válido del host del contenedor: sin confirmar → nada cambia y el registro tiene `cancelled`; confirmado → `Resolved 1 of 1 findings`;
  4. un enlace malformado → no se invoca `fake-term` y aparece una línea en `link.log`.

**Checkpoint**: el clic en un enlace abre la vista y aplica solo con confirmación.

---

## Phase 5: User Story 2 - Reporte abierto en otro equipo (Priority: P2)

**Goal**: con un host distinto, se niega y muestra el comando para el servidor correcto (FR-004).

**Independent Test**: caso "otro host" de `TestResolveLink`.

- [X] T018 [US2] Implementar el rechazo por host en `--link-session` (`internal/cli/fix_link.go`): imprimir `This report belongs to another machine (host <primeros 4>…<últimos 4>). This machine is <hostname>. On that server run: sudo ./run.sh fix <FIX-ID>`, luego `Press Enter to close`, y salir con 10 sin tomar el candado ni ejecutar `fix`
- [X] T019 [US2] Agregar a `tests/integration/resolve_link_test.go` el caso de un enlace válido con `host` de otro equipo: aparece el mensaje de rechazo, no se ejecuta `fix`, no hay intentos nuevos en `actions.ndjson` y el EICAR sigue presente

---

## Phase 6: User Story 3 - Equipos sin escritorio (Priority: P3)

**Goal**: sin el enlace o fuera de Linux, el botón copia el comando como hoy (FR-005, FR-008).

**Independent Test**: reporte de Windows/macOS/legacy en `internal/report/resolve_button_test.go`.

- [X] T020 [US3] Ampliar `internal/report/resolve_button_test.go`: con `host.os_family` `windows` o `darwin`, con `tool.flavor` `legacy` y con la solución "vigilar", el botón no tiene `data-fix-link`, sigue copiando `data-fix-command` y muestra el aviso de copiar. Verificar que el JS no navega cuando falta `data-fix-link`
- [X] T021 [US3] En `internal/cli/fix_link.go`, fuera de Linux, `--register-link`, `--unregister-link` y `--from-link` imprimen `Resolve links are only available on Linux for now.` y salen con 10. Agregar un caso en `internal/cli/help_test.go` o en una prueba nueva `internal/cli/fix_link_test.go` usando el stub de `desktop_other.go`, con un build tag de prueba si hace falta

---

## Phase 7: Polish & Cross-Cutting Concerns

- [X] T022 [P] Documentar en `docs/USO.md` (en español) la subsección "Resolver con un clic (Linux con escritorio)": registro y baja (`bin/server-analytic fix --register-link` / `./run.sh fix --register-link`, sin `sudo`), qué archivos toca, el clic (permiso del navegador, terminal y contraseña de `sudo`), el caso de otro equipo y el respaldo de copiar
- [X] T023 [P] Documentar en `docs/ARQUITECTURA.md`: `internal/desktop`, el flujo `--from-link → terminal → --link-session → sudo fix --wait`, la excepción de outfscheck y la prueba de imports
- [X] T024 Ejecutar `make lint LINT_STRICT=1`, `go test ./...` y `go test -tags integration ./tests/integration -run 'TestResolveLink|TestApply/debian|TestScanIsReadOnly'`, y corregir lo que aparezca (0 issues)
- [X] T025 Ejecutar los escenarios 1-5 de `specs/004-html-resolve-button/quickstart.md` y registrar la evidencia en `specs/004-html-resolve-button/validation.md`. El escenario 5 (clic en el navegador real) lo ejecuta el responsable en su escritorio: dejar los pasos exactos y marcarlo como pendiente de su verificación si no se puede automatizar

---

## Dependencies & Execution Order

- **Setup (F1)** → **Foundational (F2)** → historias.
- **US1b (F3)** antes de T017 (la prueba de extremo a extremo usa el registro).
- **US1 (F4)**: depende de F2. T012-T016 pueden avanzar en paralelo con US1b.
- **US2 (F5)**: depende de T014.
- **US3 (F6)**: depende de T016 y T001.
- **Polish (F7)**: al final.

### Parallel Opportunities

- F2: T002 y T005.
- US1b: T006 y T009 en paralelo con T007.
- US1: T010 y T011 en paralelo; T012 (desktop) en paralelo con T016 (HTML).
- Polish: T022 y T023.

## Parallel Example: User Story 1

```text
T010 internal/desktop/terminal_test.go   ‖   T011 internal/report/resolve_button_test.go
→ T012 terminal_linux.go   ‖   T016 html.go + report.html.tmpl
→ T013/T014/T015 internal/cli/fix_link.go + fix.go (secuencial, mismo archivo)
→ T017 tests/integration/resolve_link_test.go
```

## Implementation Strategy

1. F1 + F2: enlace validado y paquete aislado.
2. US1b + US1: registrar el enlace y resolver con un clic en Linux. Es el pedido.
3. US2 + US3: protección contra otro equipo y respaldo de copiar.
4. Polish: documentación, lint, pruebas y validación manual en el escritorio.
