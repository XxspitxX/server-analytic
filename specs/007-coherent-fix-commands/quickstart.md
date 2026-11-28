# Quickstart: validar los comandos de solución (spec 007)

Contrato: [contracts/remediation-commands.md](contracts/remediation-commands.md). Modelo:
[data-model.md](data-model.md).

## 1. Requisitos

- Go 1.27 en el PATH (`~/.local/go/bin`), Docker o Podman para la integración.
- Repositorio compilado: `make build`.

## 2. Pruebas unitarias y doradas

```bash
go test ./internal/inventory/ ./internal/detectors/appdeps/ ./internal/remediation/ ./pkg/reportschema/...
```

Se espera:

- `internal/inventory`: cada árbol de `testdata/depfix/` sale con el `origin`, `owner`, `env` y
  `direct` del data-model. Por ejemplo, un venv da `env.kind=venv` con su `bin/python`; un
  binario con el mismo módulo que un `go.mod` del árbol da `owner.kind=source`; la CLI en
  `~/.local/share/<App>/` da `vendor`; el SDK de Go da `toolchain`; `testdata/` da
  `test_fixture`.
- `internal/remediation` (`depcmd_test.go`): cada fila del contrato, por sistema (debian, rhel 7
  y 9, suse, alpine, arch, darwin, windows), produce exactamente el paso y la verificación de la
  tabla. Rutas con espacios, `'`, `"`, `$` y caracteres de control salen citadas o sin comando.
- `pkg/reportschema/fixplan`: el título, `to_version`, los pasos y la verificación tienen la
  misma versión; una pseudo-versión de Go agrega "(versión de desarrollo)" y "use vX.Y.Z o
  posterior"; los hallazgos `test_fixture` no generan soluciones.
- Prueba de "otro sistema": ningún comando de los dorados de Windows contiene `sudo`, `/bin/`,
  `/usr/`, `'` ni `apt`; ninguno de macOS contiene `apt`, `dnf`, `yum`, `zypper`, `apk` ni
  `pacman`; ninguno de Linux contiene `\Scripts\`, `.exe` ni `brew`.

## 3. De punta a punta en Linux: seguir la guía resuelve el hallazgo

```bash
go test -tags integration -count=1 ./tests/integration/ -run TestDepFix
```

Cada caso corre en un contenedor sin red para la herramienta. La base de prueba (`vulndbtest`)
marca como vulnerable la versión 1.0.0 de unos paquetes de prueba (`sa-demo-*`) y como corregida
la 1.1.0. Esos paquetes se instalan desde carpetas locales (`pip --no-index --find-links`,
tarball local de npm, `.deb`, `.apk` y `.rpm` construidos en la prueba). Por cada caso:

1. analizar → la solución tiene el origen esperado;
2. tomar los pasos **tal como los muestra la guía**, ejecutarlos en el contenedor (con el origen
   local de paquetes como única diferencia, inyectada por variable de entorno del gestor:
   `PIP_FIND_LINKS`, `npm_config_registry`, repositorio local de apt/apk/dnf) y luego la
   verificación;
3. volver a analizar → la huella ya no está.

| Caso | Imagen | Se espera |
|---|---|---|
| Paquete en venv | `python:3.12-slim` | `<venv>/bin/python -m pip install --upgrade 'sa-demo-py>=1.1.0'`; `pip show` da 1.1.0; resuelto |
| Mismo paquete en venv y en el Python base | `python:3.12-slim` | dos soluciones, cada una con su intérprete; resolver una no resuelve la otra ("no resuelto" con su ruta) |
| `requirements.txt` | `python:3.12-slim` | la guía muestra la línea `sa-demo-py==1.0.0` → `sa-demo-py>=1.1.0`; tras editar y reinstalar, resuelto |
| `package-lock.json` directa / transitiva | `node:22-slim` | directa: `npm install sa-demo-js@1.1.0`; transitiva: `overrides` + `npm install`; resuelto |
| Binario de paquete del SO | `debian:12-slim`, `rockylinux:9-minimal`, `alpine:3.20` | `apt-get --only-upgrade` / `dnf upgrade` / `apk upgrade` del paquete `sa-demo-bin`; resuelto |
| Binario con código en el equipo | `golang:1.27` | guía: actualizar en `<project_dir>` y recompilar; tras hacerlo, resuelto |
| Binario de proveedor | `debian:12-slim` | sin comando; nombra la aplicación y la carpeta; tras reemplazar el binario, resuelto |
| Archivo de prueba | `debian:12-slim` | hallazgo Info "archivo de prueba", sin solución en el plan |

## 4. macOS y Windows (manual, en un equipo real)

Con un paquete Python en un venv y un `requirements.txt` de prueba:

- macOS: analizar → `<venv>/bin/python -m pip install --upgrade '…'` sin `sudo`; si hay
  Homebrew, un binario de una fórmula sale con `brew upgrade <fórmula>`. Ejecutar los pasos y
  volver a analizar → resuelto.
- Windows (PowerShell): analizar → `& "<venv>\Scripts\python.exe" -m pip install --upgrade "…"`,
  `Set-Location "<proyecto>"` y nunca `sudo`. Ejecutar y volver a analizar → resuelto.

Anotar el resultado (salida de la verificación y del nuevo análisis) en `validation.md`.

## 5. Reporte de referencia de la máquina de desarrollo

```bash
make analyze
R=$(ls -td server-analytic-out/*/ | head -1)report.json
# soluciones de dependencias por origen
jq -r '[.findings[] | select(.domain=="app_dependencies") | .evidence.component.origin] | group_by(.) | map("\(.[0]): \(length)")[]' "$R"
# binarios sin código en el equipo que todavía piden herramientas de desarrollo (debe dar 0)
jq '[.findings[] | select(.evidence.component.origin=="binary" and .evidence.component.owner.kind!="source") | .remediation.steps[].command // empty | select(test("go get|go mod|pip install|npm install"))] | length' "$R"
```

Se espera, contra el reporte del 2026-11-24 (754 soluciones):

- 0 soluciones de binarios con `go get` en la carpeta del binario (SC-001; hoy 185);
- las 81 de paquetes instalados usan el intérprete de su entorno con ruta completa (SC-002);
- 0 soluciones con dos versiones distintas (SC-004);
- 100 % con verificación y al menos 90 % con comando (SC-006);
- las 17 de `testdata/` fuera del plan y visibles como Info (SC-008).
