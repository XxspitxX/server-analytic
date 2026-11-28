# Validation: 007-coherent-fix-commands

## T001 — Estado compartido con la spec 006 (2026-11-24)

La 006 está en curso en otra sesión (24/70 tareas). Sus cambios están en el árbol de trabajo,
sin commits (el repositorio no tiene commits). La 007 **no cambia** estas firmas, que usa la 006
o el resto del código:

| Función / tipo | Archivo | Quién la usa |
|---|---|---|
| `remediation.FixCommand(eco, name, fixed, manifest, flutter)` | `internal/remediation/fixcmd.go` | detector de malware (006) |
| `remediation.RemoveCommand(eco, name, manifest, flutter)` | `internal/remediation/fixcmd.go` | detector de malware (006) |
| `fixplan.Build(findings, owners, osFamily, distroFamily)` | `pkg/reportschema/fixplan/fixplan.go` | `internal/cli/fixplan.go`, `internal/cli/fix.go` |
| `fixplan.Representative(fx, covered)` / `fixplan.Covered` | idem | `internal/report/html.go`, `internal/cli/fix_apply.go`, `internal/ui/fixui/fixui.go` |
| `rs.Component`, `rs.Fix`, `rs.FileOwner` (campos existentes) | `pkg/reportschema/types.go`, `malware.go` | todo el código |

Regla: la 007 solo **agrega** campos y funciones. El armado nuevo de comandos vive en
`internal/remediation/depcmd.go`; los datos de origen, en `internal/inventory/origin.go`.

## Decisiones tomadas al implementar (hallazgos de /speckit-analyze)

- **C1 (Principio IV, una solución por acción)**: T017 agrupa por dueño, no solo las copias de
  `vendor`: binarios del mismo paquete del SO se unen a la solución `pkg:<paquete>`; mismo snap,
  flatpak, fórmula, carpeta de proveedor, código o instalación del lenguaje → una sola solución
  por dependencia y dueño. Los pasos listan todas las rutas cubiertas.
- **I1 (legacy)**: el módulo `legacy/` no analiza dependencias de aplicaciones ni comparte
  `internal/inventory` ni `internal/remediation`: queda fuera del alcance (spec y plan
  corregidos). T041 confirma que el legacy no cambia.
- **U1 (paquetes de prueba)**: los paquetes de prueba (`.deb`, `.apk`, wheel) se construyen en el
  host con Go (helper de prueba), no dentro de imágenes mínimas sin herramientas.

## Pruebas automáticas (2026-11-24)

| Prueba | Resultado |
|---|---|
| `internal/remediation` `depcmd_test.go` (contrato §1–§4 por sistema, comillas, S5, verificación en todas las combinaciones) | PASS. 203 combinaciones origen × sistema, todas con verificación; 166 con comando |
| `internal/inventory` (origen por parser, dueño, entorno, directa/transitiva, archivo de prueba, `requirements` con la línea exacta) | PASS |
| `internal/detectors/appdeps` (versión única con pseudo-versión, archivo de prueba → Info, intérprete del proyecto; dorados debian/rhel/alpine/darwin/windows; `TestNoForeignCommands`) | PASS |
| `pkg/reportschema/fixplan` (versión única, versión de desarrollo, título y motivo por origen, una solución por dueño, sin soluciones de prueba) | PASS |
| `internal/apply` `TestNotResolvedListsLocations` | PASS |
| `tests/schema` `TestDepOriginFields` (1.2.0 sigue válido; 1.3.0 con origen/dueño/entorno) | PASS |
| `tests/integration` `TestDepFixPython` (python:3.12-slim, sin red): venv + Python base + requirements.txt; seguir la guía tal cual resuelve el venv y el requirements; el Python base sigue "no resuelto" | PASS |
| `tests/integration` `TestDepFixBinary` (debian:12-slim, sin red): binario de un `.deb` → `apt-get install --only-upgrade` con repositorio local resuelve; binario de proveedor sin comando, resuelto al reemplazarlo | PASS |
| `make lint` | 0 issues |
| `go test ./...` | PASS |
| Compilación cruzada windows/amd64 y darwin/amd64 | OK |
| `go test -tags integration ./tests/...` (suite completa: integration 995 s, make, nonet, package, perf, schema) | PASS (incluye `tests/nonet`: los paquetes nuevos no abren conexiones) |

Corrección encontrada por la integración: un venv fuera de `$HOME` (por ejemplo `/srv/app/.venv`)
recibía `sudo`. Ahora venv, conda y pyenv son siempre del usuario dueño (sin `sudo`, con la nota
"ejecútelo como el usuario dueño del entorno"), como pide FR-011.

## T041 — legacy

`legacy/` no analiza dependencias de aplicaciones y no importa `internal/inventory` ni
`internal/remediation`. Sí usa `pkg/reportschema/fixplan` (compartido): compila y pasa
`go vet` con `go1.20.14` (`cd legacy && go1.20.14 build ./... && go1.20.14 vet ./...`), y
`pkg/reportschema` pasa sus pruebas con Go 1.20. Ningún archivo de `legacy/` cambió.

## T042 — rendimiento

Análisis completo de la máquina de referencia con `make analyze` (sin root, 1 CPU), antes
(reporte `…-20261124-104904`) y después (`…-20261124-122751`):

| | Antes | Después |
|---|---|---|
| Dominio `app_dependencies` | 55 s (20 867 elementos) | 55 s (20 873 elementos) |
| Análisis completo | 6 min 00 s | 6 min 01 s (los dos terminan por el límite de 6 min del detector de malware) |

Sin aumento medible (objetivo: ≤ 5 %).

## T043 — reporte de la máquina de referencia

Reporte nuevo de dependencias (`scan --domains app_dependencies,os_packages`, después de los
ajustes de caché y carpetas `bin`), comparado con el del 2026-11-24 10:49 (754 soluciones):

| Criterio | Antes | Después |
|---|---|---|
| Soluciones en el plan | 754 | 380 (las copias de un mismo dueño ahora son una sola solución) |
| SC-001: binarios sin código en el equipo con `go get`/`pip`/`npm` | 622 comandos | **0** |
| SC-002: paquetes instalados con el intérprete de su entorno y ruta completa | 0 | **583 de 591** (venv 394, pyenv 151, conda 38). Los 8 restantes son copias en la caché de uv, fuera de un entorno: guía sin comando ("bórrela o límpiela") |
| SC-004: soluciones con dos versiones distintas | sí (título vs paso) | **0** (y 0 componentes con dos versiones objetivo) |
| SC-006: soluciones con verificación | parcial | **100 %**; con comando **366 de 377 (97 %)** |
| SC-008: archivos de prueba | en el plan | **240 hallazgos Info**, 0 soluciones |

Orígenes de los hallazgos de dependencias: binary 3 119 (dueño: proveedor 1 963, código en el
equipo 1 070, paquete del SO 86), manifest 1 848, toolchain 1 720 (SDK `~/sdk/go1.20.14` y
`~/.local/go`), installed 591.

Ajustes hechos al validar con el reporte real:
- binarios dentro del almacén de pnpm (`.pnpm-store/v10/files/xx/…-exec`) salían como
  aplicaciones llamadas "bf", "d7"…: ahora son dueño `cache` ("Limpiar la caché .pnpm-store…",
  una sola solución);
- programas sueltos en `~/.local/bin` o `~/go/bin` se agrupaban por carpeta ("bin"): ahora cada
  uno es su propia solución con su nombre, y en `~/go/bin` la guía sugiere `go install
  <módulo>@latest`.

SC-007 (leer una solución en menos de 30 s), revisión de 5 soluciones de origen distinto en el
reporte nuevo: GitKrakenCLI (proveedor), venv de un proyecto, `requirements.txt`, SDK de Go,
caché de pnpm. En todas, el título dice qué actualizar ("Actualizar GitKrakenCLI (16
dependencias vulnerables)", "Actualizar sa-… en <entorno>") y el primer paso dice cómo.

## T044 — macOS y Windows (pendiente para el operador)

No hay equipos macOS ni Windows en este entorno. La forma de los comandos está cubierta por los
dorados `testdata/golden/report-depfix-{darwin,windows}.json` y `TestNoForeignCommands`. Para
cerrar SC-003 en esos sistemas, en un equipo real:

- **macOS**: `python3 -m venv /tmp/p/.venv && /tmp/p/.venv/bin/python -m pip install
  'sa-demo-py==1.0.0'` (o cualquier paquete vulnerable real), analizar, comprobar que la guía
  dice `'/tmp/p/.venv/bin/python' -m pip install --upgrade '…'` sin `sudo`, ejecutarla y volver
  a analizar: el hallazgo debe desaparecer.
- **Windows (PowerShell)**: lo mismo con `py -3 -m venv C:\p\.venv`; la guía debe decir
  `& "C:\p\.venv\Scripts\python.exe" -m pip install --upgrade "…"` y, para un proyecto,
  `Set-Location "C:\…"`; nunca `sudo`.

## Pendiente conocido

- npm, RHEL/Alpine (paquete del SO) y "código en el equipo" se validan por forma de comando
  (dorados), no ejecutando los pasos en contenedor (análisis U1: falta registro npm local,
  `rpmbuild` y firma de `.apk` sin red).
- G2: las soluciones agrupadas por dueño cambian de ID respecto de reportes anteriores; las
  marcas hecha/omitida de esas soluciones no se trasladan (documentado en `docs/USO.md`).

## Revisión de código (/code-review, 2026-11-24) — 10 hallazgos, todos corregidos

| # | Hallazgo | Corrección | Prueba |
|---|---|---|---|
| 1 | El re-análisis tras Apply daba "resuelto" sin haber revisado nada (sin base, dominio fallido, tiempo agotado, Ctrl+C) | `rescanDomains` devuelve error si no abre la base para paquetes o dependencias; `incompleteRescan` rechaza dominios fallidos u omitidos, `timeout`, `no_vulndb` e interrupción | `TestIncompleteRescanIsAnError` |
| 2 | Arch: `pacman -Sy <pkg>` es una actualización parcial (no soportada) | `pacman -Syu --noconfirm <pkg>` | `TestArgvPerFamily`, `TestApply/arch` (contenedor) |
| 3 | Debian: dpkg abortaba en la pregunta de un archivo de configuración modificado (sin stdin) | `-o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold` | `TestArgvPerFamily`, `TestApply/debian` (contenedor) |
| 4 | **(007)** El nombre de un `requirements*.txt` entraba sin citar en `pip install -r` (inyección al pegar el comando) | Se cita para la shell del sistema y, si tiene metacaracteres, el paso queda sin comando | `TestRequirementsFileNameIsQuoted` |
| 5 | **(007)** Un único paquete sin corrección quedaba con clave sin `pkg:` y no se unía con el programa del mismo paquete | `mergeUnfixed` restaura el grupo original (clave `pkg:<nombre>` y ecosistema) | `TestSingleUnfixedPackageMergesOwnedBinary` |
| 6 | La verificación comparaba versiones del SO por segmentos (`~deb`, epoch) | `vulndb.CompareVersions` con las reglas del ecosistema (las mismas que Match); segmentos solo si no se conoce | `TestVerifyUsesEcosystemVersionRules` |
| 7 | Windows: varias copias idénticas en cuarentena fallaban desde la segunda | Si el contenido ya está en cuarentena (mismo hash), se quita la copia | `TestQuarantineIdenticalCopies` |
| 8 | Con varias versiones instaladas (kernels), la verificación leía la primera | `pkgVersion` toma la mayor | `TestVerifyUsesEcosystemVersionRules` |
| 9 | **(007)** Familia `fedora` sin comando en `depcmd` | `fedora` en el caso RPM y `dnf` en `pkgMgr` (la detección real ya da `rhel`) | `TestFedoraOSPackage` |
| 10 | `scan --quiet`: condición muerta `!g.Quiet \|\| true` | Se quita; el resumen final se muestra siempre, como dice el contrato ("muestra solo el resumen final") | — |

Después de las correcciones: `make lint` 0 issues, `go test ./...` PASS, legacy compila con
Go 1.20, y en contenedores `TestApply` (debian, arch, con los gestores reales),
`TestStepByStep`, `TestDepFixPython` y `TestDepFixBinary` PASS.
