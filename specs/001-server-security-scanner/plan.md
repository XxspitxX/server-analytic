# Implementation Plan: Analizador Local de Seguridad para Servidores

**Branch**: `001-server-security-scanner` | **Date**: 2026-11-19 | **Spec**: [spec.md](./spec.md)

**Input**: Feature specification from `specs/001-server-security-scanner/spec.md`

## Summary

`server-analytic` es una herramienta de línea de comandos en Go, compilada como un binario
estático por cada SO y arquitectura. Se copia a cada servidor y lo analiza **en local**, en modo
**solo lectura** y **sin ninguna conexión de red**. Revisa nueve áreas, más el escaneo de malware:

- paquetes del SO y dependencias de aplicaciones vulnerables;
- puertos expuestos y procesos sospechosos;
- persistencia, cuentas, hardening estilo CIS y permisos o secretos;
- nivel de parches y fin de soporte.

Muestra cada incidencia en pantalla **a medida que la detecta**. Al terminar, genera un plan de
acción priorizado con pasos de remediación específicos para el SO y la distribución detectados.

**Enfoque técnico:**

- Inventario con OSV-SCALIBR; procesos y sockets con gopsutil.
- Base de vulnerabilidades y firmas de malware en un paquete `.sadb` firmado. Lo genera un
  segundo binario, `server-analytic-db`, en una estación con internet, de modo que el escáner no
  contiene ningún cliente HTTP.
- Motor de reglas declarativas para hardening.
- Arquitectura de eventos que alimenta a la vez la TUI en vivo (Bubble Tea), un stream NDJSON
  persistido con fsync y el reporte final (JSON, HTML, Markdown, SBOM).
- Un flavor `legacy` (Go 1.20) cubre CentOS 6 y Windows Server 2008 R2/2012.
- Un `Makefile` con menú interactivo orquesta la construcción, la validación, el uso y la
  distribución.

Las decisiones y sus alternativas están en [research.md](./research.md).

## Technical Context

**Language/Version**: Go 1.27.x para el flavor main. Go 1.20.14 para el flavor legacy, en un
módulo separado (`legacy/`); ver research R1.

**Primary Dependencies**:

- `github.com/google/osv-scalibr` (inventario, SBOM, comparación de versiones);
- `github.com/shirou/gopsutil/v4` (procesos, sockets);
- `golang.org/x/sys`, `golang.org/x/term`;
- `go.etcd.io/bbolt` (índice de la base);
- `github.com/klauspost/compress/zstd`;
- `github.com/jedisct1/go-minisign` (firmas);
- Yargo (YARA en Go puro; **sujeto a un spike**, con plan B y plan C en R6);
- `github.com/spf13/cobra` (CLI);
- `github.com/charmbracelet/bubbletea` y `lipgloss` (TUI);
- `go.yaml.in/yaml/v3`;
- `howett.net/plist`.

Todas son CGO-free.

**Storage**: Solo archivos locales, sin servicios de base de datos.

| Archivo | Contenido |
|---------|-----------|
| `.sadb` | tar firmado con un índice bbolt de solo lectura |
| `findings.ndjson` | Stream append-only con fsync |
| `report.json`, `report.html`, `report.md`, `sbom.cdx.json` | Reportes |
| `<data-dir>/history/` | Últimos 10 análisis, para el diff |
| `guide-state.json` | Estado del modo guiado |

**Testing**:

- `go test` con fixtures en `testdata/`: salidas reales, archivos `/proc` simulados, bases dpkg,
  rpm y apk de muestra, hives de registro exportados, y sshd_config y sudoers de ejemplo.
- Validación de esquemas con `santhosh-tekuri/jsonschema/v6`.
- Integración en contenedores de 9 distribuciones.
- `strace` con `unshare --net` para demostrar que no hay red.
- Matriz de CI con Linux, Windows y macOS, y QEMU para 386 y arm.

**Target Platform**:

- **main**: Linux kernel ≥ 3.2 (amd64, arm64, 386, armv6/v7), cualquier distribución con modo
  genérico; Windows 10 / Server 2016 o superior (amd64, arm64, 386); macOS 13 o superior (amd64,
  arm64); ChromeOS a través de Crostini (los binarios de Linux).
- **legacy**: Linux kernel 2.6.32–3.1; Windows 7 / Server 2008 R2 a 2012 R2; macOS 10.13–12.

**Project Type**: CLI (un binario escáner por plataforma, más una herramienta de construcción de la
base para la estación).

**Performance Goals**:

- Análisis por defecto en menos de 10 min en un servidor con menos de 2 000 paquetes (SC-002).
- Primer progreso en menos de 10 s; cada hallazgo visible en menos de 2 s; el progreso nunca pasa
  más de 5 s sin actualizarse (SC-002a).
- Consolidación de 200 reportes en menos de 2 min (SC-008).

**Constraints**:

- 0 conexiones de red y 0 escrituras fuera del output-dir y el data-dir (SC-003).
- CPU de 1 núcleo como máximo por defecto, con nice/ionice al mínimo.
- Memoria pico de menos de 512 MB en el flavor main y menos de 256 MB en 32 bits (objetivo de
  diseño).
- Base descomprimida de menos de 1 GB (límite de mmap en 32 bits).
- Interfaz y reportes en español.

**Scale/Scope**:

- 200 servidores, con un inventario de SO desconocido.
- Hasta más de 10 000 paquetes por servidor (con timeouts por dominio).
- 10 dominios de detección (los 9 de la spec más el subdominio de malware).
- Alrededor de 150 reglas de hardening iniciales en 7 paquetes de reglas.
- 15 binarios por release (10 main y 5 legacy), más el builder.

Todos los puntos que estaban marcados como **NEEDS CLARIFICATION** quedaron resueltos en
[research.md](./research.md). El único elemento con riesgo abierto es la librería YARA (Yargo),
que tiene un spike obligatorio y planes alternativos definidos.

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-check after Phase 1 design.*

| # | Principio / Sección | Cómo lo cumple el diseño | Estado |
|---|---------------------|-------------------------------|--------|
| I | Ejecución 100 % local, cero conexiones (NO NEGOCIABLE) | El escáner no tiene cliente HTTP ni TLS (`make verify-nonet` revisa el grafo de imports). No escucha puertos. Los puertos se enumeran leyendo sockets, sin escaneo activo. La base de vulnerabilidades llega como archivo firmado. La descarga vive en otro binario que no se despliega en los servidores. La prueba con `strace` y `unshare --net` confirma 0 `connect`/`bind`/`listen` | ✅ PASS |
| II | Binario único multiplataforma en Go | Binario estático `CGO_ENABLED=0` por SO y arquitectura, con código de cada SO aislado con build tags (`*_linux.go`, `*_windows.go`, `*_darwin.go`). Los dominios no soportados se reportan como `not_applicable` y el modo sin privilegios declara lo que omitió. **Desviaciones justificadas**: el toolchain legacy (Go 1.20) y el segundo binario (builder); ver Complexity Tracking | ⚠️ PASS con justificación |
| III | Solo lectura y mínimo impacto (NO NEGOCIABLE) | Todas las escrituras pasan por `internal/outfs`, y un analizador de vet lo hace cumplir en CI. Los comandos externos pasan por `internal/sysexec`, con una allowlist de solo lectura. Hay remediación guiada pero nunca ejecutada. No hay explotación. Se usan nice/ionice, `GOMAXPROCS=1` y timeouts por dominio | ✅ PASS |
| IV | Remediación accionable | Cada Finding incluye severidad, CVSS, KEV y EPSS, evidencia, riesgo, pasos por distribución y verificación. El plan priorizado sigue la fórmula de R8. `TestRemediationCoverage` hace cumplir SC-005 | ✅ PASS |
| V | Análisis exhaustivo basado en estándares | Se cubren los 9 dominios y el malware desde la primera versión (FR-017a). Se usan OSV, SCALIBR, KEV, EPSS, endoflife.date, CIS (como referencia), YARA-Forge y MalwareBazaar. Todo va embebido, sin herramientas externas obligatorias | ✅ PASS |
| VI | Reportes estructurados y consolidables offline | JSON Schema versionado, HTML y Markdown autocontenidos, host_id estable, comando `fleet` y códigos de salida 0–4 por severidad | ✅ PASS |
| VII | Seguridad de la propia herramienta (v1.2.0) | Pocas dependencias, todas justificadas en R2–R7. `govulncheck`, `gosec`, `staticcheck` y `golangci-lint` corren en `make validate`. GoReleaser genera builds reproducibles, firma minisign, SHA-256 y SBOM para los binarios **main y legacy**. **Flavor legacy**: se aplica la "Excepción del flavor legacy" de la constitución v1.2.0: `make validate-legacy` corre govulncheck y exige `legacy/SECURITY-TRIAGE.md` firmado. Un hallazgo alcanzable bloquea el release salvo aceptación "alcanzable, no explotable" con las 6 condiciones, verificadas por `scripts/legacy-triage.sh` (KEV, trazas prohibidas, huella de traza, firma posterior a `go.sum`). La advertencia es visible en cada ejecución. Los secretos se redactan, los archivos tienen permisos 0600 y no hay telemetría | ✅ PASS |
| VIII | Operación simple con menú `make` | `make` muestra el menú numerado y todos los objetivos son invocables de forma directa ([contracts/makefile.md](./contracts/makefile.md)). El binario incluye `--help` por subcomando y el modo `guide` | ✅ PASS |
| — | Restricciones técnicas | La base funciona 100 % offline, con aviso a los 7 días. El rendimiento está en Technical Context. El idioma es español mediante el catálogo `internal/i18n` | ✅ PASS |
| — | Flujo y puertas de calidad | Los detectores se escriben con fixtures primero. Hay una matriz de CI de 3 SO y 9 distribuciones. Los esquemas se validan en tests. El release solo procede tras `make validate` | ✅ PASS |

**Resultado del gate inicial**: PASS. Las dos desviaciones están registradas y justificadas abajo.

**Re-evaluación después de la Fase 1**: el diseño (data model, contratos y quickstart) no
introduce violaciones nuevas.

- El contrato de la CLI confirma que solo `server-analytic-db` usa la red.
- El contrato del `.sadb` mantiene las escrituras dentro del data-dir.
- El esquema del reporte hace obligatorias la remediación y la verificación para severidad Media
  o superior (Principio IV).

**PASS**.

## Project Structure

### Documentation (this feature)

```text
specs/001-server-security-scanner/
├── plan.md                         # Este archivo
├── research.md                     # Fase 0: decisiones técnicas R1–R13
├── data-model.md                   # Fase 1: entidades, validaciones, estados
├── quickstart.md                   # Fase 1: escenarios de validación de punta a punta
├── contracts/
│   ├── cli.md                      # Subcomandos, flags, códigos de salida
│   ├── report.schema.json          # JSON Schema del reporte (v1.0.0)
│   ├── live-events.schema.json     # Esquema NDJSON de eventos en vivo
│   ├── vulndb-bundle.md            # Formato y reglas de aceptación del .sadb
│   └── makefile.md                 # Menú y objetivos de make
├── checklists/requirements.md
└── tasks.md                        # Fase 2 (/speckit-tasks; no lo crea este comando)
```

### Source Code (repository root)

```text
go.mod                              # module server-analytic (go 1.27)
Makefile                            # menú + objetivos (contracts/makefile.md)
.goreleaser.yaml
.golangci.yml

cmd/
├── server-analytic/main.go         # escáner (SIN net/http; lo verifica verify-nonet)
└── server-analytic-db/main.go      # builder de la base (solo en la estación, usa red)

internal/
├── cli/                            # comandos cobra: scan, guide, diff, report, fleet, db, doctor
├── engine/                         # orquestador: scheduler, errgroup+semáforo, timeouts, eventos
│   └── events/                     # tipos Event, bus fan-out, heartbeat
├── platform/                       # detección de SO/distro/entorno, privilegios, prioridad, host_id
│   ├── platform_linux.go
│   ├── platform_windows.go
│   └── platform_darwin.go
├── outfs/                          # ÚNICO punto de escritura (0600/ACL), lock
├── sysexec/                        # allowlist de comandos de solo lectura
├── inventory/                      # wrapper de SCALIBR + extractores propios de Windows y macOS
├── vulndb/                         # lectura .sadb, verificación minisign, matcher, KEV/EPSS/EOL
├── detectors/
│   ├── detector.go                 # interfaz Detector{Domain(); Applicable(); Run(ctx, emit)}
│   ├── ospackages/
│   ├── appdeps/
│   ├── ports/
│   ├── processes/
│   ├── malware/                    # hashes + YARA (Yargo) + heurísticas
│   ├── persistence/
│   ├── accounts/
│   ├── hardening/                  # motor de reglas declarativas
│   ├── filesystem/                 # SUID/SGID, world-writable, secretos
│   └── patchlevel/                 # EOL, reinicio pendiente, KB/UBR
├── rules/packs/                    # YAML embebido: linux-common, debian, rhel, suse, alpine, windows, macos
├── remediation/                    # plantillas YAML por rule_id × distro, render de comandos
│   └── templates/
├── findings/                       # modelo, fingerprint, prioridad (R8), merge, diff
├── report/                         # writer NDJSON, report.json, HTML/MD (html/template), SBOM
│   └── templates/
├── fleet/                          # consolidación
├── ui/
│   ├── live/                       # TUI Bubble Tea en vivo + renderer texto/ndjson
│   └── guide/                      # modo guiado
├── i18n/                           # catálogo es.yaml
└── tools/outfscheck/               # analizador go vet que prohíbe escrituras fuera de outfs

pkg/
└── reportschema/                   # tipos del reporte, compatible con go 1.20 (lo comparte legacy)

legacy/                             # módulo separado: go 1.20
├── go.mod
└── cmd/server-analytic-legacy/

dbbuilder/                          # lógica del builder (fuentes, normalización, YARA filtering)
└── sources/                        # osv, alas, elsa, arch, msrc, kev, epss, eol, malwarebazaar, yara

testdata/                           # fixtures por detector y por distro
tests/
├── integration/                    # Dockerfiles por distro + escenarios sembrados (quickstart §3)
├── nonet/                          # prueba strace/unshare
└── schema/                         # validación de reportes contra contracts/
```

**Structure Decision**: Es un proyecto CLI único en Go, con estas características:

- Dos `main` en el módulo principal: el escáner y el builder de la base.
- Un módulo legacy separado, que comparte solo `pkg/reportschema`.
- Todo el código interno va bajo `internal/`. La única API exportada es `pkg/reportschema`, para
  que el flavor legacy y herramientas futuras lean el reporte con los mismos tipos.
- Cada dominio de detección es un paquete independiente que implementa la interfaz `Detector`.
  Eso permite probarlo con fixtures de forma aislada y activarlo o desactivarlo (FR-017).
- El código de cada SO vive en archivos con build tags dentro de cada paquete.

## Complexity Tracking

> Desviaciones del Constitution Check que requieren justificación.

| Desviación | Por qué es necesaria | Alternativa más simple rechazada porque |
|------------|----------------------|------------------------------------------|
| **Flavor legacy compilado con Go 1.20.14** (toolchain sin soporte). **Ya no es una desviación**: lo cubre de forma explícita la "Excepción del flavor legacy" de la constitución (v1.1.0, ampliada en v1.2.0) (Principio VII y Restricciones Técnicas). Se mantiene aquí para trazabilidad | La spec (aclaración Q4) exige analizar servidores viejos. Go ≥ 1.21 no corre en Windows < 10 / Server 2016, y Go ≥ 1.24 no corre en kernel Linux < 3.2. El riesgo se acota así: módulo separado y pequeño, sin código de red, solo lectura, que procesa datos locales y una base firmada; revisión obligatoria de govulncheck, bloqueo por hallazgos alcanzables salvo aceptación firmada y revalidada, y advertencia visible (FR-005b) | *Solo Go 1.27*: deja fuera CentOS 6 y Server 2008 R2/2012, lo que viola la spec. *Todo en Go 1.20*: congela el proyecto sin parches de seguridad y sin SCALIBR, gopsutil v4 ni Bubble Tea |
| **Segundo binario `server-analytic-db`** (el Principio II habla de un binario único) | Saca todo el código de red del escáner, lo que da una garantía **comprobable** del Principio I. El builder nunca se copia a los servidores: el binario que se despliega sigue siendo uno solo por plataforma | *Flag `--online-update` en el escáner*: lo permite el Principio I, pero obliga a incluir `net/http` y TLS en los 200 servidores y elimina la verificación automática de "cero red" |
| **Allowlist de comandos externos** (`lsof`, `ioreg`, `dscl`, `rpm`, `auditpol`, `netsh`…) en un diseño que es "autosuficiente" | Algunos datos no tienen una API estable sin cgo, por ejemplo los sockets en macOS, IOPlatformUUID o la política de auditoría en Windows. Son comandos de solo lectura, con rutas absolutas, timeouts y sin argumentos derivados del contenido analizado | *Reimplementar con cgo o con APIs privadas*: rompe `CGO_ENABLED=0` (Principio II). *Omitir esos datos*: reduce la cobertura del Principio V |
