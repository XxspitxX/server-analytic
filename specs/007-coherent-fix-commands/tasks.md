---

description: "Task list for 007-coherent-fix-commands"
---

# Tasks: Comandos de solución coherentes con el sistema y con el origen del hallazgo

**Input**: Design documents from `/specs/007-coherent-fix-commands/`

**Prerequisites**: plan.md, spec.md, research.md (R1–R10), data-model.md,
contracts/remediation-commands.md, quickstart.md

**Tests**: SÍ. La spec pide probar que "la solución sí resuelve" (SC-003) y la constitución exige
pruebas por puerta de calidad. Cada historia lleva sus pruebas antes de la implementación.

**Organization**: por historia de usuario (US1–US5 de spec.md).

## Format: `[ID] [P?] [Story] Description`

- **[P]**: se puede hacer en paralelo (otro archivo, sin depender de tareas pendientes)
- **[Story]**: historia a la que pertenece (US1…US5)

## Path Conventions

Proyecto único Go en la raíz: `internal/`, `pkg/`, `schemas/`, `tests/`, `testdata/`, `docs/`.

---

## Phase 1: Setup

**Purpose**: preparar el terreno sin chocar con la spec 006 (en curso en otra sesión, R10)

- [X] T001 Revisar el estado actual (sin commitear) de `pkg/reportschema/types.go`, `pkg/reportschema/fixplan/fixplan.go`, `internal/remediation/fixcmd.go` y `internal/inventory/apps.go` que dejó la spec 006, y anotar en `specs/007-coherent-fix-commands/validation.md` (crear) qué funciones y firmas usa la 006, que la 007 NO debe cambiar (`FixCommand`, `RemoveCommand`, `Representative`, `Build`)
- [X] T002 [P] Crear los árboles de prueba en `testdata/depfix/`: `venv/` (con `pyvenv.cfg`, `bin/python` vacío ejecutable y `lib/python3.12/site-packages/sa_demo_py-1.0.0.dist-info/METADATA`), `conda/` (con `conda-meta/`), `pyenv/versions/3.13.3/…`, `win-venv/` (`Lib\site-packages`, `Scripts\python.exe`, `pyvenv.cfg`), `broken-venv/` (sin intérprete), `sysdist/usr/lib/python3/dist-packages/…`, `proj-req/requirements.txt` (`sa-demo-py==1.0.0`) con `.venv/`, `proj-npm/` (`package.json` + `package-lock.json` v3 con `sa-demo-js` directa y `sa-demo-dep` transitiva), `proj-go/` (`go.mod` con `module example.com/sademo` y un requisito `// indirect`), `gosdk/go1.20.14/` (`VERSION`, `bin/go`, `src/go.mod`), `vendorapp/.local/share/DemoCLI/versions/1/` y `snap/demo/12/`, `flatpak/app/org.demo.App/`, `Cellar/demo/1.0/`, `proj-x/testdata/requirements.txt`
- [X] T003 [P] Agregar un ayudante de base de prueba en `internal/vulndb/vulndbtest/depfix.go` que devuelva los `vulndbtest.Pkg` de `sa-demo-py` (PyPI), `sa-demo-js` y `sa-demo-dep` (npm), `example.com/sademo/lib` (Go), `sa-demo-bin` (Debian, Alpine, Rocky) con la 1.0.0 vulnerable y la 1.1.0 corregida, más un aviso con `fixed` en pseudo-versión de Go (`0.58.1-0.20261009181718-2f1f834330b2`) y otro con `fixed` `0.52.0` sobre el mismo módulo

---

## Phase 2: Foundational (Blocking Prerequisites)

**Purpose**: esquema, origen en el inventario y armador de comandos base. Ninguna historia
empieza antes.

- [X] T004 Agregar a `pkg/reportschema/types.go`, sin cambiar campos existentes: en `Component` los campos opcionales `Origin string \`json:"origin,omitempty"\`` (valores `binary` | `installed` | `manifest` | `toolchain`), `Direct *bool \`json:"direct,omitempty"\`` ("solo con origin = manifest"), `Owner *DepOwner \`json:"owner,omitempty"\``, `Env *DepEnv \`json:"env,omitempty"\``, `ProjectDir string \`json:"project_dir,omitempty"\``, `TestFixture bool \`json:"test_fixture,omitempty"\``; los tipos `DepOwner{Kind, Name, Dir, Manager}` (`kind`: `os_package` | `snap` | `flatpak` | `homebrew` | `source` | `toolchain` | `vendor`) y `DepEnv{Kind, Root, Interpreter, Scope}` (`kind`: `venv` | `conda` | `pyenv` | `framework` | `base` | `system` | `local` | `broken`; `scope`: `user` | `system`); en `Fix` el campo `ToVersionDev bool \`json:"to_version_dev,omitempty"\``; y `SchemaVersion = "1.3.0"`
- [X] T005 [P] Actualizar `schemas/report.schema.json` con los campos de T004 como opcionales (enums incluidos) y comprobar con `go test ./tests/schema/` que un reporte 1.2.0 (`testdata/golden/report-fixplan.json`) y uno 1.3.0 validan
- [X] T006 Marcar el origen en cada parser de `internal/inventory/apps.go` (research R1): `binary` en `parseGoBinary`, `parseJar` y `parseDepsJSON`; `installed` en `parseDistInfo`; `manifest` en los lockfiles y manifiestos; `toolchain` cuando la ubicación está bajo una raíz con `VERSION` + `src/go.mod` + `bin/go`. Guardar además en `inventory.Component` (campos internos, fuera del esquema) `MainModule` (de `bi.Main.Path` en `parseGoBinary`) y `ModulePath` (de `mf.Module.Mod.Path` en `parseGoMod`). `ProjectDir` = carpeta del lockfile en `manifest`
- [X] T007 [P] Crear `internal/inventory/origin.go` con `IsTestFixture(path string) bool` (un segmento `testdata`, `fixtures`, `__fixtures__`, `test-fixtures`, o `fixtures` bajo `test/`, `tests/` o `spec/`, research R9) y fijar `TestFixture` en `collectApps`; pruebas en `internal/inventory/origin_test.go` (incluido `proj-x/testdata/requirements.txt` de T002 y un falso positivo como `/srv/attestdata/`)
- [X] T008 Crear `internal/remediation/depcmd.go` con la base del armador: `QuoteSh(s) (string, bool)` (comillas simples, `'` → `'\''`, rechaza caracteres de control), `QuotePS(s) (string, bool)` (comillas dobles, escapa `` ` `` `$` `"`, rechaza control), `needsElevation(host, path, scope) bool` (R7: paquete del SO, ruta fuera de `$HOME` y del proyecto, o `scope = system`; nunca en darwin+Homebrew ni en windows) y la firma `DepRemediation(h platform.Host, d DepInput) (*rs.Remediation, *rs.Verification)` con `DepInput{Component, TargetVersion, TargetDev, ReleaseHint, ManifestLine, ProjectPython}`; si un nombre o versión no pasa `safeargs` (S5) o una ruta no se puede citar, el paso sale sin comando
- [X] T009 [P] Pruebas de la base en `internal/remediation/depcmd_test.go`: comillas sh y PowerShell con espacios, `'`, `"`, `$`, `` ` `` y caracteres de control; tabla de `needsElevation` por sistema
- [X] T010 Conectar el armador en `internal/detectors/appdeps/appdeps.go`: si el componente tiene `Origin`, armar `findings.Spec.Remediation` y `Verification` con `remediation.DepRemediation` (el riesgo sigue saliendo de `vuln-app.yaml`); copiar `origin`, `direct`, `owner`, `env` y `project_dir` a `evidence.component`. Sin `Origin` (reportes o parsers no cubiertos), se usa la plantilla actual sin cambios

**Checkpoint**: el reporte trae el origen de cada dependencia y el armador existe. Las historias
pueden avanzar en paralelo.

---

## Phase 3: User Story 1 - Programas compilados: decir qué aplicación actualizar (Priority: P1) 🎯 MVP

**Goal**: ningún programa compilado recibe herramientas de desarrollo en su carpeta. Se le dice
qué paquete, gestor, código o aplicación actualizar (contrato §1).

**Independent Test**: analizar `testdata/depfix/` y un contenedor con `sa-demo-bin` instalado
como `.deb`/`.rpm`/`.apk`: cada binario tiene el dueño correcto; seguir la guía y volver a
analizar elimina el hallazgo (quickstart §3).

### Tests for User Story 1 ⚠️

- [X] T011 [P] [US1] Pruebas de dueño en `internal/inventory/origin_test.go`: `FileOwner` → `os_package` con `manager` por familia; `snap/demo/12/…` → `snap` `demo`; `flatpak/app/org.demo.App/…` → `flatpak`; `Cellar/demo/1.0/…` → `homebrew` `demo`; binario con `MainModule` = `ModulePath` de un `go.mod` del análisis → `source` con `Dir` = carpeta del `go.mod`; `.jar` bajo `target/` o `build/` de un proyecto Maven/Gradle → `source`; binario bajo `gosdk/` → `toolchain`; `vendorapp/.local/share/DemoCLI/versions/1/demo` → `vendor` con `Name` `DemoCLI` y `Dir` `…/.local/share/DemoCLI`
- [X] T012 [P] [US1] Pruebas del contrato §1 en `internal/remediation/depcmd_test.go`: una fila por caso y sistema (debian, rhel 7 → `yum`, rhel 9 → `dnf`, suse, alpine, arch, darwin, windows): paso y verificación exactos de 1a–1e, ningún `go get`/`go mod`/`pip`/`npm` salvo en `source`, `sudo` solo en 1a/snap/flatpak de sistema, `winget upgrade --name "<DisplayName>"` opcional solo con `DisplayName`, nota "borre las versiones viejas" con varias copias, `stdlib` en `source` → "compile con Go <v> o posterior"
- [X] T013 [P] [US1] Prueba de integración `TestDepFixBinary` en `tests/integration/depfix_test.go` (`-tags integration`): en `debian:12-slim`, `rockylinux:9-minimal` y `alpine:3.20`, construir dentro del contenedor un paquete local `sa-demo-bin` 1.0.0 y 1.1.0 (`dpkg-deb`, `rpmbuild` o `abuild`/tar `.apk` firmado de prueba) con un binario Go que enlaza `example.com/sademo/lib`; analizar, ejecutar el paso de la guía tal cual con el repositorio local como única diferencia, ejecutar la verificación y volver a analizar: la huella desaparece. Caso `vendor` en debian: la guía no tiene comando y nombra la carpeta; tras reemplazar el binario por uno corregido, resuelto. Caso `source` en `golang:1.27`: guía con `cd '<project_dir>'` + `go get … && go mod tidy` + "vuelva a compilar"

### Implementation for User Story 1

- [X] T014 [US1] Implementar `ResolveOwner` en `internal/inventory/origin.go` (research R2): orden `FileOwner` → snap/flatpak/homebrew por ruta → `source` (módulo principal o `.jar` en `target/`/`build/`) → `toolchain` → `vendor` (primer nivel bajo `/opt`, `~/.local/share`, `~/Applications`, `/Applications`, `C:\Program Files`, `C:\Program Files (x86)`, `%LOCALAPPDATA%\Programs`; si nada coincide, la carpeta del binario), con caché por carpeta; llamarlo al terminar `Collect` para `origin` `binary` y `toolchain`
- [X] T015 [P] [US1] Leer `InstallLocation` además de `DisplayName` en las claves `Uninstall` de `internal/inventory/platform_windows.go` y exponer un mapa carpeta → `DisplayName` que use `ResolveOwner` para `vendor` en Windows
- [X] T016 [US1] Implementar en `internal/remediation/depcmd.go` los pasos y la verificación del contrato §1 (1a `os_package` con `PkgMgr` por familia; 1b snap, flatpak sistema/usuario y homebrew sin `sudo`; 1c `source` con los comandos de proyecto de §3 en `owner.dir` + paso "vuelva a compilar y reemplace <ruta>"; 1d `vendor` sin comando, `winget` opcional y nota de copias; 1e `stdlib`), con descripciones en español
- [X] T017 [US1] Agrupar por dueño en `pkg/reportschema/fixplan/fixplan.go` (Principio IV, análisis C1): binarios cuyo dueño es un paquete del SO → clave `pkg:<owner.name>` (se unen a la solución de ese paquete, que conserva su `to_version`); snap/flatpak/homebrew → `app:<kind>:<name>`; `vendor` y `toolchain` → `app:<kind>:<owner.dir>` (una sola acción, actualizar o borrar la aplicación o la instalación, para todas sus dependencias; sin `to_version`, título "Actualizar <owner.name> (<N> dependencias vulnerables)"); `source` → `dep:<eco>:<dep>:owner:<owner.dir>` (cada dependencia es un comando distinto); los pasos de la guía listan todas las rutas cubiertas; los demás orígenes conservan su clave

**Checkpoint**: los 185 binarios del reporte de referencia ya no reciben `go get` (SC-001).

---

## Phase 4: User Story 2 - Paquetes instalados: usar el intérprete de ese entorno (Priority: P1)

**Goal**: cada paquete Python instalado se actualiza con el intérprete de su entorno, con ruta
completa; el Python del sistema, con el gestor de la distribución (contrato §2).

**Independent Test**: el mismo paquete vulnerable en un venv y en el Python base produce dos
soluciones con su propio intérprete; ejecutar una resuelve solo esa (quickstart §3).

### Tests for User Story 2 ⚠️

- [X] T018 [P] [US2] Pruebas de entorno en `internal/inventory/origin_test.go` con los árboles de T002: `venv` → `kind=venv`, `interpreter=<raíz>/bin/python`, `scope=user`; `conda`; `pyenv`; `framework` (macOS); `win-venv` → `<raíz>\Scripts\python.exe`; instalación base de Windows en `Program Files` → `scope=system`; `sysdist` con dueño en `FileOwner` → `kind=system` sin intérprete; `/usr/local/lib/python3.12/dist-packages` sin dueño → `kind=local`, `scope=system`; `broken-venv` → `kind=broken` sin intérprete
- [X] T019 [P] [US2] Pruebas del contrato §2 en `internal/remediation/depcmd_test.go`: Linux/macOS `'<interpreter>' -m pip install --upgrade '<pkg>>=<v>'` sin `cd` ni `sudo` (salvo `scope=system`); Windows `& "<interpreter>" -m pip install --upgrade "<pkg>>=<v>"` con nota de administrador si `scope=system`; `system` → gestor de la distribución con el paquete dueño + aviso de no usar pip; `local` → aviso; `broken` → sin comando y "vuelva a crearlo desde <project_dir>/<archivo>"; verificación `-m pip show <pkg>` con el mismo intérprete
- [X] T020 [P] [US2] Prueba de integración `TestDepFixPython` en `tests/integration/depfix_test.go`: en `python:3.12-slim`, instalar `sa-demo-py` 1.0.0 desde una carpeta local de wheels en un venv y en el Python base; analizar → dos soluciones con intérpretes distintos; ejecutar solo la del venv con `PIP_FIND_LINKS`/`PIP_NO_INDEX` apuntando a la carpeta local; volver a analizar → la del venv resuelta, la del base "no resuelta" con su ruta

### Implementation for User Story 2

- [X] T021 [US2] Implementar `ResolveEnv` en `internal/inventory/origin.go` (tabla de research R3) para componentes `installed` de PyPI, comprobando el intérprete con sysfs; usar `FileOwner` para `system`; guardar `Env` y, para `broken`, `ProjectDir` con `provenance`/`ProjectOf` si existe
- [X] T022 [US2] Implementar en `internal/remediation/depcmd.go` los pasos y la verificación del contrato §2 para cada `env.kind`, con `QuoteSh`/`QuotePS` y la elevación de T008

**Checkpoint**: las 81 soluciones de paquetes instalados usan el intérprete de su entorno
(SC-002).

---

## Phase 5: User Story 3 - Archivos de proyecto: que la corrección quede escrita (Priority: P2)

**Goal**: la versión corregida queda en el manifiesto y el lockfile; las transitivas no se
agregan como directas (contrato §3).

**Independent Test**: en `proj-req` y `proj-npm`, seguir la guía deja el archivo con la versión
corregida y el nuevo análisis no repite los hallazgos (quickstart §3).

### Tests for User Story 3 ⚠️

- [X] T023 [P] [US3] Pruebas de directa/transitiva en `internal/inventory/apps_test.go` (research R5): `package-lock` v3 (`packages[""]`), `yarn.lock` y `pnpm-lock.yaml` con `package.json`, `composer.lock` con `composer.json`, `Cargo.lock` con `Cargo.toml`, `Gemfile.lock` (`DEPENDENCIES`), `go.mod` (`// indirect`), `poetry.lock` con `pyproject.toml`, `Pipfile.lock` con `Pipfile`, NuGet `"type"`; sin manifiesto al lado → `Direct = nil`; y que `requirements.txt` guarde la línea exacta en `ManifestLine`
- [X] T024 [P] [US3] Pruebas del contrato §3 en `internal/remediation/depcmd_test.go`: una fila por archivo × directa/transitiva × sistema (Linux, darwin, windows con `Set-Location "<dir>"`), incluida la edición de línea de `requirements.txt` (muestra `sa-demo-py==1.0.0` → `sa-demo-py>=1.1.0`), el intérprete del proyecto (`.venv`/`venv`/`env` con `pyvenv.cfg`, si no `python3` o `py -3`) y que nunca aparezca `sudo`
- [X] T025 [P] [US3] Prueba de integración `TestDepFixManifest` en `tests/integration/depfix_test.go`: `python:3.12-slim` con `proj-req` (editar la línea como dice la guía + reinstalar con wheels locales) y `node:22-slim` con `proj-npm` (directa: `npm install sa-demo-js@1.1.0`; transitiva: `overrides` + `npm install`, con `npm_config_registry` apuntando a un registro local de tarballs o `npm pack`); volver a analizar → resuelto

### Implementation for User Story 3

- [X] T026 [US3] Detectar directa/transitiva en `internal/inventory/apps.go` leyendo el manifiesto de al lado según research R5 y fijar `Direct`; guardar `ManifestLine` en `parseRequirements` (campo interno de `inventory.Component`)
- [X] T027 [US3] Implementar en `internal/inventory/origin.go` `ProjectPython(projectDir)`: `.venv`, `venv` o `env` con `pyvenv.cfg` dentro del proyecto (`bin/python` o `Scripts\python.exe`); vacío si no hay
- [X] T028 [US3] Implementar en `internal/remediation/depcmd.go` los pasos y la verificación del contrato §3 (tabla completa, con `cd`/`Set-Location` a `project_dir`, mecanismo de forzado para transitivas y nombre del paquete que la trae si el lockfile lo dice). `FixCommand` de `fixcmd.go` queda sin cambios para malware (R10)

**Checkpoint**: las soluciones de archivos de proyecto dejan la versión escrita.

---

## Phase 6: User Story 4 - Una sola versión y comandos del sistema correcto (Priority: P2)

**Goal**: título, pasos, comando y verificación con la misma versión; versiones de desarrollo
marcadas; ningún comando de otro sistema; archivos de prueba fuera del plan (FR-009).

**Independent Test**: reportes dorados por sistema sin dos versiones en ninguna solución y sin
marcadores de otro sistema; los hallazgos de `testdata/` salen como Info y sin solución.

### Tests for User Story 4 ⚠️

- [X] T029 [P] [US4] Pruebas en `internal/detectors/appdeps/appdeps_test.go`: con los avisos `0.52.0` y `0.58.1-0.20261009181718-2f1f834330b2` de T003 sobre el mismo módulo, todos los hallazgos del componente tienen `evidence.target_version` = la pseudo-versión, `target_dev = true`, `target_release_hint = "0.58.1"`, y sus pasos y verificación usan esa versión; un hallazgo bajo `testdata/` sale con `severity = info`, `test_fixture = true` y `original_severity` igual a la que tenía
- [X] T030 [P] [US4] Pruebas en `pkg/reportschema/fixplan/fixplan_test.go`: `to_version` = `target_version`, `to_version_dev`, título "Actualizar <dep> a <v> en <owner.name|env.root|project_dir> (versión de desarrollo)", `guide_only_reason` por origen, y ningún `Fix` para hallazgos `test_fixture`
- [X] T031 [P] [US4] Prueba dorada `TestDepFixGolden` en `internal/report/depfix_golden_test.go`: renderizar los árboles de T002 con hosts falsos debian, rhel, alpine, darwin y windows y comparar con `testdata/golden/report-depfix-<sistema>.json` (`-update` para regenerar); y `TestNoForeignCommands`: en windows ningún comando con `sudo`, `/bin/`, `/usr/`, `'`, `apt`, `dnf`; en darwin ninguno con `apt`, `dnf`, `yum`, `zypper`, `apk`, `pacman`; en linux ninguno con `\Scripts\`, `.exe`, `brew`; y en todos, ninguna solución con dos versiones distintas entre título, pasos y verificación

### Implementation for User Story 4

- [X] T032 [US4] Exportar `PickVersion` y una nueva `IsDevVersion(v) bool` y `ReleaseHint(v) string` en `pkg/reportschema/fixplan/fixplan.go` (pseudo-versión de Go `X.Y.Z-0.<14>-<12>` o `X.Y.Z-<pre>.0.<14>-<12>` → hint `X.Y.Z`; prerelease `-rc`/`-beta`/`-alpha`/`.devN`/`aN`/`bN`/`rcN`), dejando `pickVersion` como envoltorio para no cambiar llamadas existentes
- [X] T033 [US4] En `internal/detectors/appdeps/appdeps.go`, antes de armar los hallazgos de un componente, calcular `target_version = fixplan.PickVersion(fixed de todos los avisos)`, `target_dev` y `target_release_hint`, guardarlos en la evidencia y pasarlos a `DepRemediation`; aplicar `IsTestFixture` → `severity = info` + `test_fixture` + `original_severity` y la guía de un paso del contrato §5
- [X] T034 [US4] En `pkg/reportschema/fixplan/fixplan.go`: `ToVersion` desde `evidence.target_version` cuando existe (si no, `PickVersion` como hoy), `ToVersionDev`, título por origen, nuevos motivos en inglés `ReasonShipsWithApp` ("update the application that ships this program"), `ReasonOwnEnvironment` ("update it in its own environment"), `ReasonDependencyFile` ("update the project's dependency file") según `evidence.component.origin`, y omitir del plan los hallazgos con `test_fixture`
- [X] T035 [US4] Mostrar "(versión de desarrollo)" y la nota "use <hint> o posterior cuando esté publicada" en `internal/report/templates/report.html.tmpl`, `internal/report/templates/report.md.tmpl` y en el detalle de `internal/ui/fixui/fixui.go`, y la etiqueta "archivo de prueba" en los hallazgos con `test_fixture` (en español, como el resto del reporte)

**Checkpoint**: ninguna solución con dos versiones ni comandos de otro sistema (SC-004, SC-005);
`testdata/` fuera del plan (SC-008).

---

## Phase 7: User Story 5 - La solución es una solución: verificación que lo prueba (Priority: P2)

**Goal**: toda solución tiene verificación; al terminar, la sesión dice "resuelto" o "no
resuelto" con las ubicaciones que siguen vulnerables.

**Independent Test**: en los casos de quickstart §3, la verificación pasa tras seguir la guía; si
se actualiza otro entorno, el resultado es "no resuelto" con la ruta exacta.

### Tests for User Story 5 ⚠️

- [X] T036 [P] [US5] Prueba `TestEveryDepFixHasVerification` en `internal/remediation/depcmd_test.go`: para cada combinación origen × dueño/entorno × sistema del contrato, hay verificación; y en el conjunto dorado de T031, al menos el 90 % con comando (`vendor` y `toolchain` con procedimiento)
- [X] T037 [P] [US5] Prueba en `internal/apply/steps_test.go` y `internal/apply/apply_test.go`: cuando el nuevo análisis encuentra todavía huellas de la solución, el resultado dice `Not resolved: still vulnerable at <ubicación>` (una línea por ubicación, máximo 5 y "and N more") y el registro guarda las ubicaciones

### Implementation for User Story 5

- [X] T038 [US5] Completar en `internal/remediation/depcmd.go` las verificaciones que falten del contrato (procedimiento "vuelva a analizar: <ruta> no debe aparecer con <dep> menor que <v>" para `vendor` y `toolchain`, contrato §4)
- [X] T039 [US5] En `internal/apply/apply.go` (`finishFix`), cuando `Resolved < Total`, listar las ubicaciones de las huellas que siguen (de `evidence.component.location` o `evidence.path`) en el mensaje (en inglés, constitución 2.2.1) y en `Attempt.Rescan` (nuevo campo `StillAt []string` en `internal/apply/log.go`)

**Checkpoint**: 100 % de soluciones con verificación (SC-006) y resultado explícito.

---

## Phase 8: Polish & Cross-Cutting Concerns

- [X] T040 [P] Documentar en `docs/USO.md` cómo leer una solución según su origen (tabla del contrato resumida, con un ejemplo por origen) y en `docs/ARQUITECTURA.md` el flujo inventario → origen/dueño/entorno → `depcmd` → plan
- [X] T041 [P] Confirmar que el módulo `legacy/` no cambia (no analiza dependencias de aplicaciones ni importa `internal/inventory`/`internal/remediation`, análisis I1): `git status legacy/` sin cambios y `make build-legacy` si el toolchain está
- [X] T042 Medir el tiempo del análisis completo en la máquina de referencia antes y después (`make analyze`), y anotar en `specs/007-coherent-fix-commands/validation.md` que no sube más de un 5 %
- [X] T043 Ejecutar quickstart §5 (`jq`) sobre el nuevo reporte de la máquina de referencia y anotar en `validation.md` SC-001 (0 binarios con herramientas de desarrollo sin código en el equipo), SC-002 (intérprete con ruta completa en todos los `installed`), SC-004, SC-006 y SC-008, comparando con el reporte del 2026-11-24
- [X] T044 Validación manual en macOS y Windows según quickstart §4 (o anotar en `validation.md` que queda pendiente para el operador, con los comandos exactos a probar)
- [X] T045 `make lint` (0 issues) y `go test ./...` y `go test -tags integration ./tests/...`; anotar los resultados en `validation.md`

---

## Dependencies & Execution Order

### Phase Dependencies

- **Setup (Phase 1)**: sin dependencias. T001 antes de tocar archivos compartidos con la 006.
- **Foundational (Phase 2)**: después de Setup. Bloquea todas las historias. Orden: T004 → (T005 ∥ T006 ∥ T007 ∥ T008 → T009) → T010.
- **US1 y US2 (P1)**: después de Phase 2; independientes entre sí (US1 toca la parte de dueños de `origin.go` y §1 de `depcmd.go`; US2, la de entornos y §2: coordinar ediciones del mismo archivo).
- **US3 (P2)**: después de Phase 2. Su caso `source` de US1 (T016) reutiliza los comandos de §3, así que T016 puede empezar con los comandos de §3 de `go.mod` y completarse cuando termine T028.
- **US4 (P2)**: después de Phase 2. T031 (dorados) conviene al final, cuando US1–US3 ya generan comandos.
- **US5 (P2)**: T036 necesita US1–US3; T037/T039 son independientes (apply).
- **Polish**: al final.

### Within Each User Story

- Pruebas primero (deben fallar), después implementación.
- `origin.go` (datos) antes que `depcmd.go` (comandos), y este antes que la integración.

### Parallel Opportunities

- Setup: T002 ∥ T003.
- Foundational: T005 ∥ T007 ∥ T009 (después de T004/T008).
- Pruebas de cada historia ([P]) en paralelo entre sí.
- US1 ∥ US2 ∥ US3 con cuidado en `origin.go` y `depcmd.go` (secciones distintas del mismo archivo).
- T015 (Windows) ∥ T014.
- T040 ∥ T041.

---

## Parallel Example: User Story 1

```bash
# Pruebas de US1 en paralelo:
Task: "T011 Pruebas de dueño en internal/inventory/origin_test.go"
Task: "T012 Pruebas del contrato §1 en internal/remediation/depcmd_test.go"
Task: "T013 TestDepFixBinary en tests/integration/depfix_test.go"

# Implementación en paralelo donde no comparten archivo:
Task: "T014 ResolveOwner en internal/inventory/origin.go"
Task: "T015 InstallLocation/DisplayName en internal/inventory/platform_windows.go"
```

## Parallel Example: User Story 2

```bash
Task: "T018 Pruebas de entorno en internal/inventory/origin_test.go"
Task: "T019 Pruebas del contrato §2 en internal/remediation/depcmd_test.go"
Task: "T020 TestDepFixPython en tests/integration/depfix_test.go"
```

---

## Implementation Strategy

### MVP First (User Story 1)

1. Phase 1 + Phase 2.
2. Phase 3 (US1): los programas compilados dejan de recibir `go get`. Es el caso más numeroso
   (185) y el que el responsable señaló.
3. **Parar y validar**: quickstart §2 (unitarias de US1) y §3 (`TestDepFixBinary`).

### Incremental Delivery

1. US1 → binarios correctos (SC-001).
2. US2 → intérprete correcto (SC-002).
3. US3 → la corrección queda escrita en el proyecto.
4. US4 → una versión, sistema correcto, archivos de prueba fuera del plan (SC-004, SC-005, SC-008).
5. US5 → verificación y "no resuelto" explícito (SC-006).
6. Polish → documentación, legacy, rendimiento y validación en la máquina real (SC-003, SC-007).

---

## Notes

- [P] = otro archivo, sin depender de tareas pendientes.
- Nada de esto ejecuta comandos de guía: los pasos de dependencias siguen siendo "solo guía" (FR-018, Principio III).
- No cambiar las firmas que usa la spec 006 (T001).
- Marcar cada tarea como [X] al terminarla.
