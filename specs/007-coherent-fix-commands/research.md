# Research: Comandos de solución coherentes (spec 007)

Base: código actual (2026-11-24) y el reporte de referencia
`server-analytic-out/stealph-MS-7C91-20261124-104904/report.json` (754 soluciones).

Estado de partida:

- `internal/inventory/apps.go` arma cada dependencia con `Source: "app"` y una ubicación. No
  guarda **cómo** se encontró: un binario Go (`parseGoBinary`), un `METADATA` de `site-packages`
  (`parseDistInfo`) y un lockfile terminan iguales.
- `internal/detectors/appdeps/appdeps.go` arma las variables de la plantilla `vuln-app.yaml`
  con `ProjectDir = path.Dir(ubicación)` y un `FixCommand` por ecosistema. La plantilla siempre
  dice `cd {{.ProjectDir}}` + `{{.FixCommand}}`. De ahí salen los 185 `go get` en carpetas de
  binarios y los 81 `cd …dist-info && pip install`.
- Cada hallazgo usa **su** `fixed_version`; la solución agrupada usa `pickVersion` (la mayor).
  El paso que se muestra sale de `fixplan.Representative`, que busca el hallazgo con esa versión.
  Si no coincide por formato, se muestra otro hallazgo y aparecen dos versiones distintas.
- `inventory.Result.FileOwner` ya tiene ruta → paquete del SO (dpkg, rpm, apk, pacman), y
  `internal/provenance` (spec 006) sabe subir a la raíz de un proyecto (`ProjectOf`).

## R1. Origen de la dependencia: se decide en el inventario

- **Decision**: cada parser fija un origen en el componente: `binary` (binario Go, `.jar`,
  `deps.json` de una aplicación .NET publicada), `installed` (`.dist-info/METADATA`, y en el
  futuro otros paquetes instalados), `manifest` (lockfiles y manifiestos) o `toolchain`
  (dependencias dentro de una instalación del lenguaje). `toolchain` se reconoce por la raíz:
  carpeta con `VERSION` + `src/go.mod` + `bin/go` (SDK de Go). La marca `test_fixture` es
  aparte y se combina con cualquier origen (R9).
- **Rationale**: el parser es el único que sabe con certeza qué leyó. Decidirlo después por la
  ruta sería adivinar (un `METADATA` y un `go.mod` pueden estar en cualquier carpeta).
- **Alternatives considered**: clasificar por extensión o ruta en el detector. Se descarta por
  frágil: no distingue un `go.mod` de proyecto de uno de un SDK, ni un ejecutable de un
  archivo de datos.

## R2. Dueño de un binario o de un paquete instalado

- **Decision**: orden de resolución, solo con lo que ya está en el equipo:
  1. `FileOwner` del inventario → `os_package` (nombre del paquete; gestor de la distribución);
  2. ruta de gestor de aplicaciones → `snap` (`/snap/<nombre>/<rev>/…`), `flatpak`
     (`/var/lib/flatpak/app/<id>/…`, `~/.local/share/flatpak/app/<id>/…`), `homebrew`
     (`…/Cellar/<fórmula>/<versión>/…` en `/opt/homebrew` o `/usr/local`);
  3. código en el equipo → `source` (un binario Go cuyo módulo principal, de `buildinfo`,
     coincide con el `module` de un `go.mod` encontrado en el análisis; un `.jar` dentro de
     `target/` o `build/` de un proyecto Maven/Gradle). Se guarda la carpeta del código;
  4. instalación del lenguaje → `toolchain` (R1);
  5. si no → `vendor`, con la carpeta de la aplicación: el primer nivel bajo `/opt`,
     `~/.local/share`, `~/Applications`, `/Applications`, `C:\Program Files[ (x86)]` o
     `%LOCALAPPDATA%\Programs`. En Windows, si una entrada de `Uninstall` del registro tiene
     `InstallLocation` que contiene el binario, se usa su `DisplayName`.
- **Rationale**: cubre los 185 binarios del reporte de referencia: CLI de GitKraken →
  `vendor` (`~/.local/share/GitKrakenCLI`); binarios de `dist/` y `bin/` del propio repo →
  `source` (mismo módulo que `go.mod`); el SDK de Go → `toolchain`.
- **Alternatives considered**: ejecutar `dpkg -S`, `snap list` o `winget list` durante el
  análisis. Se descarta: el análisis no ejecuta gestores (Principio III, solo lectura con
  sysfs) y `winget` no está en Windows Server. `winget upgrade --name "<DisplayName>"` solo se
  ofrece como paso opcional cuando se conoce el `DisplayName`, con la nota "si winget está
  disponible".

## R3. Intérprete del entorno de un paquete Python instalado

- **Decision**: desde `…/<sitedir>/<pkg>.dist-info/METADATA` se sube a la raíz del entorno:

  | Diseño | Raíz | Intérprete | Alcance |
  |---|---|---|---|
  | `<raíz>/lib/pythonX.Y/site-packages` con `pyvenv.cfg` | entorno virtual | `<raíz>/bin/python` | usuario |
  | idem con `conda-meta/` | entorno conda | `<raíz>/bin/python` | usuario (sistema si está fuera de `$HOME`) |
  | `~/.pyenv/versions/X.Y.Z/lib/…` | versión pyenv | `<raíz>/bin/python` | usuario |
  | `/Library/Frameworks/Python.framework/Versions/X.Y/lib/…` (macOS) | Python.org | `<raíz>/bin/python3` | sistema |
  | `<raíz>\Lib\site-packages` con `pyvenv.cfg` (Windows) | entorno virtual | `<raíz>\Scripts\python.exe` | usuario |
  | `<raíz>\Lib\site-packages` sin `pyvenv.cfg` (Windows) | instalación base | `<raíz>\python.exe` | sistema si está en `Program Files` |
  | `/usr/lib/python3/dist-packages`, `/usr/lib/pythonX.Y/site-packages` con dueño en `FileOwner` | Python del sistema | — | sistema → gestor de la distribución (R2.1) |
  | `/usr/local/lib/pythonX.Y/{dist,site}-packages` sin dueño | instalación manual en el sistema | `/usr/local/bin/pythonX.Y` | sistema (`sudo`) + aviso |

  El intérprete se comprueba con sysfs. Si no existe (entorno movido o roto), el origen queda
  `installed` con entorno `broken` y la guía propone recrearlo desde el archivo de dependencias
  del proyecto (`ProjectOf`), sin comando inventado.
- **Rationale**: `<python> -m pip` con la ruta completa garantiza que se actualiza **ese**
  entorno; es la forma que recomienda la documentación de pip. En el Python del sistema, pip
  rompe paquetes de la distribución (PEP 668), por eso se usa el gestor.
- **Alternatives considered**: `pip` a secas o `source activate`. Se descarta: depende del PATH
  del operador, que es justo el error de hoy.

## R4. Archivos de proyecto: que la versión quede escrita

- **Decision**: tabla por ecosistema (detalle en `contracts/remediation-commands.md`):

  | Archivo | Directa | Transitiva |
  |---|---|---|
  | `package-lock.json` | `npm install <pkg>@<v>` | `"overrides"` en `package.json` + `npm install` |
  | `yarn.lock` | `yarn add <pkg>@<v>` (v1) / `yarn up <pkg>@<v>` (berry) | `"resolutions"` + `yarn install` |
  | `pnpm-lock.yaml` | `pnpm update <pkg>@<v>` | `"pnpm": {"overrides"}` + `pnpm install` |
  | `requirements*.txt` | reemplazar la línea `<pkg>==<v_actual>` por `<pkg>>=<v>` (se muestra la línea leída) + `<python> -m pip install -r <archivo>` | igual (los `requirements` congelados no distinguen) |
  | `poetry.lock` | `poetry add '<pkg>>=<v>'` | `poetry update <pkg>` si la restricción lo permite; si no, agregar la restricción |
  | `Pipfile.lock` | `pipenv install '<pkg>>=<v>'` | `pipenv update <pkg>` |
  | `go.mod` | `go get <mod>@v<v> && go mod tidy` | igual (`go get` marca `// indirect`) |
  | `Cargo.lock` | `cargo update -p <pkg> --precise <v>` | igual |
  | `Gemfile.lock` | `bundle update <gem> --conservative` | igual |
  | `composer.lock` | `composer require <pkg>:^<v>` | `composer update <pkg> --with-dependencies` + nombre del paquete que la trae |
  | `packages.lock.json` (NuGet) | `dotnet add package <pkg> --version <v>` | igual (forma documentada de fijar una transitiva) |
  | `pom.xml` | `mvn versions:use-dep-version …` | `<dependencyManagement>` con la versión |
  | `pubspec.lock` | `dart`/`flutter pub upgrade <pkg>` | igual |

  Los comandos se ejecutan **en la carpeta del proyecto** (la del lockfile). El intérprete de
  Python del proyecto: `.venv/`, `venv/` o `env/` con `pyvenv.cfg` dentro del proyecto; si no,
  `python3` (Linux/macOS) o `py -3` (Windows).
- **Rationale**: `pip install` sin tocar `requirements.txt` vuelve atrás en el próximo
  despliegue. Las herramientas de la tabla escriben manifiesto y lockfile.
- **Alternatives considered**: editar el archivo desde la herramienta. Se descarta: la
  herramienta no ejecuta comandos de guía ni escribe archivos del proyecto (Principio III).

## R5. Directa o transitiva

- **Decision**: se decide al leer el lockfile, con el manifiesto de al lado: `package-lock`
  v2/v3 (`packages[""].dependencies` y `devDependencies`), `yarn.lock`/`pnpm-lock.yaml`
  (`package.json`), `composer.lock` (`composer.json` `require`/`require-dev`), `Cargo.lock`
  (`Cargo.toml`), `Gemfile.lock` (sección `DEPENDENCIES`), `go.mod` (comentario
  `// indirect`), `poetry.lock` (`pyproject.toml`), `Pipfile.lock` (`Pipfile`), NuGet
  (`"type": "Direct"`). Se guarda `direct: true|false`; si no se puede saber, `null` y la guía
  cubre los dos casos.
- **Rationale**: es información que ya está en disco; sin ella, `npm install minimist@1.2.6`
  agrega como directa una dependencia que no lo era.
- **Alternatives considered**: resolver el árbol completo. Innecesario: basta saber si es
  directa para elegir el comando.

## R6. Una versión por solución, y versiones de desarrollo

- **Decision**: el detector ya recorre todos los avisos de un componente en un bucle. Antes de
  armar los hallazgos calcula `target = pickVersion(fixed de todos los avisos)` (la misma regla
  que el plan) y la usa en **todas** las plantillas del componente. La evidencia de cada
  hallazgo conserva su `fixed_version`. Así el paso, el título (`to_version`) y la verificación
  coinciden siempre. Una versión es "de desarrollo" si es una pseudo-versión de Go
  (`X.Y.Z-0.<14 dígitos>-<12 hex>` o `X.Y.Z-<pre>.0.<14>-<12>`) o una prerelease (`-rc`,
  `-beta`, `-alpha`, `.devN`, `aN`/`bN`/`rcN` de PEP 440). En pseudo-versiones de Go, la primera
  versión publicada que la incluye es `X.Y.Z` (la pseudo-versión `X.Y.Z-0.…` es posterior a
  `X.Y.(Z-1)` y anterior a `X.Y.Z`); la guía dice "use vX.Y.Z o posterior cuando esté
  publicada". La base no trae listas de versiones publicadas, así que no se inventa otra.
- **Rationale**: elimina el caso "título 0.58.1-0.2026…, paso v0.52.0".
- **Alternatives considered**: recalcular los pasos en el plan. Se descarta: los pasos se
  renderizan una vez por hallazgo, y mover el renderizado al plan rompe la sesión paso a paso y
  Apply, que leen la remediación del hallazgo representativo.

## R7. Comandos del sistema correcto

- **Decision**:
  - comillas: `sh` con comillas simples (`'` → `'\''`) en Linux/macOS; PowerShell con comillas
    dobles y escape de `` ` `` y `$` en Windows; nunca comillas simples en Windows (también
    sirven en `cmd` si el operador pega ahí la ruta);
  - elevación: `sudo` solo si el paso toca algo del sistema: paquete del SO, ruta fuera de
    `$HOME` y de la carpeta del proyecto del usuario, o entorno de alcance sistema. Nunca en
    Homebrew, en entornos de usuario ni en Windows; en Windows, nota "PowerShell como
    administrador" cuando el destino está en `Program Files`;
  - gestor por distribución: `apt-get` (debian), `dnf`/`yum` (rhel, según versión), `zypper`
    (suse), `apk` (alpine), `pacman` (arch), `brew` (darwin); los mismos que ya usan
    `PkgMgr`/`Install` en `internal/remediation`;
  - una prueba recorre todos los comandos de los reportes de referencia por sistema y rechaza
    marcadores de otro sistema (`sudo`, `/bin/`, `apt` en Windows; `apt` en macOS o RHEL;
    `\Scripts\` en Linux).
- **Rationale**: la constitución pide comandos exactos para el sistema detectado (IV).
- **Alternatives considered**: comandos genéricos con nota "adapte a su sistema". Es lo que
  hay hoy en `generic` y es lo que se quiere evitar.

## R8. Verificación por origen

- **Decision**:

  | Origen | Verificación |
  |---|---|
  | paquete del SO | `dpkg-query -W -f='${Version}\n' <pkg>`, `rpm -q <pkg>`, `apk info -v <pkg>`, `pacman -Q <pkg>`, `brew list --versions <fórmula>` |
  | snap / flatpak | `snap list <nombre>` / `flatpak info <id>` |
  | entorno Python | `<python> -m pip show <pkg>` (mismo intérprete que el paso) |
  | proyecto | `npm ls <pkg>`, `yarn why <pkg>`, `pnpm why <pkg>`, `<python> -m pip show <pkg>` + la línea del archivo, `poetry show <pkg>`, `go list -m <mod>`, `cargo tree -i <pkg>`, `bundle info <gem>`, `composer show <pkg>`, `dotnet list package --include-transitive`, `mvn dependency:tree -Dincludes=<g>:<a>` |
  | `source` | igual que proyecto, en la carpeta del código, y volver a analizar el binario recompilado |
  | `vendor`, `toolchain` | procedimiento: "vuelva a analizar: el programa no debe aparecer con <dep> < <v>" (sin comando: no hay forma local de leer la versión del proveedor) |

  La sesión paso a paso y Apply ya vuelven a analizar lo afectado al final (S7); el resultado
  "resuelto / no resuelto" sale de ese nuevo análisis, que repite las ubicaciones que siguen
  vulnerables.
- **Rationale**: SC-006 pide al menos 90 % con comando. En el reporte de referencia los
  `vendor`/`toolchain` son unos 30 de 754.
- **Alternatives considered**: `go version -m <binario>`. Necesita Go en el servidor, que en
  general no está.

## R9. Archivos de prueba

- **Decision**: una ruta es de prueba si alguno de sus segmentos es `testdata`, `fixtures`,
  `__fixtures__`, `test-fixtures`, o `fixtures` bajo `test/`, `tests/` o `spec/`. El hallazgo
  queda con severidad `info`, `evidence.test_fixture = true` y
  `evidence.original_severity = <la de antes>`. `fixplan.Build` no crea soluciones para
  hallazgos con `test_fixture` (siguen en la lista de hallazgos y en el resumen como Info). La
  guía dice: "Archivo de prueba: no requiere acción si no se usa en producción. Si esta carpeta
  se despliega, trátelo como un hallazgo <original_severity>".
- **Rationale**: decisión Q1 de la spec (opción A); mismo criterio que la 006 con EICAR. No
  viola el Principio IV porque ningún hallazgo Medio o superior queda fuera del plan: los de
  prueba pasan a Info.
- **Alternatives considered**: excluir `testdata/` del recorrido. Se descarta: oculta un
  despliegue real desde una carpeta de prueba.

## R10. Coordinación con la spec 006 (en curso en otra sesión)

- **Decision**: la 007 toca `internal/inventory/apps.go`, `internal/detectors/appdeps`,
  `internal/remediation/templates/vuln-app.yaml`, `internal/remediation/fixcmd.go`,
  `pkg/reportschema/types.go` y `pkg/reportschema/fixplan`. La 006 también toca `types.go`,
  `fixplan` y `fixcmd.go` (`RemoveCommand`, `FixCommand` compartido con malware). Regla: la 007
  **agrega** funciones y campos sin cambiar las firmas que usa la 006. El nuevo armado de
  comandos vive en un archivo propio (`internal/remediation/depcmd.go`) y `FixCommand` queda
  como está para malware. El esquema pasa a 1.3.0 solo con campos nuevos y opcionales.
- **Rationale**: evita conflictos con trabajo sin commitear de otra sesión.
- **Alternatives considered**: esperar a que termine la 006. Se puede hacer igual; la regla
  sirve en los dos casos.
