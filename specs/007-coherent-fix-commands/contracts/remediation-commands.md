# Contrato: pasos, comandos y verificación por origen y sistema (spec 007)

Este contrato define **qué ve el operador** en cada solución de dependencia (`update_dependency`).
Las pruebas de `internal/remediation` y los reportes de referencia (quickstart) lo comprueban
caso por caso. `<v>` es `evidence.target_version`. Las descripciones van en español
(constitución, Idioma); los comandos no se traducen.

Notación: `Q(x)` = ruta citada para la shell del sistema (R7): `'x'` en Linux/macOS,
`"x"` en Windows (PowerShell).

## 1. `origin = binary`

### 1a. `owner.kind = os_package`

| Sistema | Paso | Verificación |
|---|---|---|
| debian | `sudo apt-get update && sudo apt-get install --only-upgrade <pkg>` | `dpkg-query -W -f='${Version}\n' <pkg>` |
| rhel | `sudo dnf upgrade <pkg>` (`yum` en RHEL/CentOS 7) | `rpm -q <pkg>` |
| suse | `sudo zypper update <pkg>` | `rpm -q <pkg>` |
| alpine | `sudo apk upgrade <pkg>` (sin `sudo` si el análisis corrió como root) | `apk info -v <pkg>` |
| arch | `sudo pacman -Syu <pkg>` | `pacman -Q <pkg>` |

Descripción: "El programa <ruta> es del paquete <pkg> del sistema. Actualice ese paquete: la
versión que lo corrige debe traer <dep> <v> o posterior". Nota: si la distribución todavía no
publica la versión corregida, "vigile las actualizaciones del paquete".

### 1b. `snap` / `flatpak` / `homebrew`

| Dueño | Paso | Verificación |
|---|---|---|
| snap | `sudo snap refresh <nombre>` | `snap list <nombre>` |
| flatpak (sistema) | `sudo flatpak update <id>` | `flatpak info <id>` |
| flatpak (usuario) | `flatpak update --user <id>` | `flatpak info --user <id>` |
| homebrew | `brew upgrade <fórmula>` (nunca `sudo`) | `brew list --versions <fórmula>` |

### 1c. `source` (código en el equipo)

1. "El programa <ruta> se compiló desde el código de <project_dir>. Actualice ahí la
   dependencia" → comando de proyecto de la sección 3 para ese ecosistema, con `cd Q(<project_dir>)`.
2. "Vuelva a compilar el programa y reemplace <ruta>" (sin comando: el proceso de compilación
   es del proyecto; si el proyecto tiene `Makefile` con objetivo `build`, se sugiere `make build`
   en la nota).

Verificación: la de proyecto (sección 3) + "vuelva a analizar <ruta>".

### 1d. `vendor`

1. "El programa <ruta> lo instaló la aplicación <name> (carpeta <dir>). Actualícela desde su
   proveedor o reinstálela; si no la usa, bórrela" (sin comando).
2. Windows con `DisplayName` conocido: paso opcional `winget upgrade --name "<DisplayName>"`,
   nota "si winget está disponible; si no, use el instalador del proveedor".
3. Si hay varias copias de la misma aplicación (varias versiones en carpetas hermanas), nota
   "después de actualizar, borre las versiones viejas que queden en <dir>".

Verificación: procedimiento "vuelva a analizar: <ruta> no debe aparecer con <dep> menor que <v>".

### 1e. Biblioteca estándar (`name = stdlib`)

Mismas reglas 1a–1d. En `source`, el paso 1 es "compile con Go <v> o posterior".

## 2. `origin = installed` (PyPI)

| `env.kind` | Linux / macOS | Windows |
|---|---|---|
| `venv`, `conda`, `pyenv`, `framework`, `base`, `local` | `Q(<interpreter>) -m pip install --upgrade '<pkg>>=<v>'` (`sudo` solo si `scope = system`) | `& Q(<interpreter>) -m pip install --upgrade "<pkg>>=<v>"` (nota "PowerShell como administrador" si `scope = system`) |
| `system` | gestor de la distribución con el paquete dueño (1a) + aviso: "no use pip sobre el Python del sistema: puede romper paquetes de la distribución" | — |
| `broken` | sin comando: "el entorno <root> ya no tiene intérprete; vuelva a crearlo desde <project_dir>/<archivo de dependencias>" | igual |

`local` (`/usr/local/…` sin dueño) agrega el aviso de que esa instalación no la gestiona la
distribución.

Verificación: `Q(<interpreter>) -m pip show <pkg>` (`& Q(…)` en Windows): "Version" debe ser
<v> o posterior.

## 3. `origin = manifest`

Todos los pasos empiezan con `cd Q(<project_dir>)` (en Windows, `Set-Location Q(<project_dir>)`).

| Archivo | `direct = true` o `null` | `direct = false` (además, nombre del paquete que la trae si se conoce) | Verificación |
|---|---|---|---|
| `package-lock.json` | `npm install <pkg>@<v>` | agregar en `package.json`: `"overrides": {"<pkg>": "<v>"}` y `npm install` | `npm ls <pkg>` |
| `yarn.lock` | `yarn add <pkg>@<v>` | `"resolutions": {"<pkg>": "<v>"}` y `yarn install` | `yarn why <pkg>` |
| `pnpm-lock.yaml` | `pnpm update <pkg>@<v>` | `"pnpm": {"overrides": {"<pkg>": "<v>"}}` y `pnpm install` | `pnpm why <pkg>` |
| `requirements*.txt` | "Cambie la línea `<línea actual>` por `<pkg>>=<v>`" + `Q(<python>) -m pip install -r <archivo>` | igual | `Q(<python>) -m pip show <pkg>` |
| `poetry.lock` | `poetry add '<pkg>>=<v>'` | `poetry update <pkg>` | `poetry show <pkg>` |
| `Pipfile.lock` | `pipenv install '<pkg>>=<v>'` | `pipenv update <pkg>` | `pipenv graph` |
| `go.mod` | `go get <mod>@v<v> && go mod tidy` | igual | `go list -m <mod>` |
| `Cargo.lock` | `cargo update -p <pkg> --precise <v>` | igual | `cargo tree -i <pkg>` |
| `Gemfile.lock` | `bundle update <gem> --conservative` | igual | `bundle info <gem>` |
| `composer.lock` | `composer require <pkg>:^<v>` | `composer update <pkg> --with-dependencies` | `composer show <pkg>` |
| `packages.lock.json` | `dotnet add package <pkg> --version <v>` | igual | `dotnet list package --include-transitive` |
| `pom.xml` | `mvn versions:use-dep-version -Dincludes=<g>:<a> -DdepVersion=<v>` | `<dependencyManagement>` con `<g>:<a>:<v>` | `mvn dependency:tree -Dincludes=<g>:<a>` |
| `pubspec.lock` | `dart pub upgrade <pkg>` / `flutter pub upgrade <pkg>` | igual | `dart pub deps` |

`<python>` del proyecto: `.venv`, `venv` o `env` con `pyvenv.cfg` dentro de `project_dir`
(`bin/python`, `Scripts\python.exe`); si no hay, `python3` (Linux/macOS) o `py -3` (Windows).
Nunca `sudo` en esta sección.

## 4. `origin = toolchain`

"La dependencia está dentro de la instalación de <lenguaje> en <dir> (versión <x>). Actualice
esa instalación o bórrela si ya no la usa" (sin comando). Verificación: procedimiento "vuelva a
analizar".

## 5. Archivos de prueba (`test_fixture = true`)

Severidad Info, sin solución en el plan. Guía de un paso: "Archivo de prueba: no requiere
acción si no se usa en producción. Si esta carpeta se despliega, trátelo como un hallazgo
<original_severity> y siga la guía del origen correspondiente".

## 6. Reglas comunes

- Título de la solución = `Actualizar <dep> a <v>` + " en " + (`owner.name` si `binary`,
  `env.root` si `installed`, `project_dir` si `manifest`). Si `target_dev`, agrega
  "(versión de desarrollo)" y una nota: "use <target_release_hint> o posterior cuando esté
  publicada".
- Una misma versión `<v>` en título, pasos y verificación (FR-013).
- Ningún comando de otro sistema: en Windows nunca `sudo`, `/bin/`, `/usr/`, comillas simples ni
  `apt`/`dnf`; en macOS nunca gestores de Linux; en Linux nunca `\Scripts\`, `.exe`, `brew`.
- Si algún valor no pasa `safeargs` o una ruta no se puede citar, el paso sale sin comando y con
  la descripción completa (S5).
