---

description: "Task list for 001-server-security-scanner"
---

# Tasks: Analizador Local de Seguridad para Servidores

**Input**: Design documents from `specs/001-server-security-scanner/`

**Prerequisites**: plan.md, spec.md, research.md, data-model.md, contracts/, quickstart.md

**Tests**: INCLUIDOS. La constitución exige pruebas primero en cada detector, con fixtures,
validación de esquema de los reportes JSON y una matriz de CI multiplataforma (sección "Flujo de
Desarrollo y Puertas de Calidad"). Las tareas de test van antes de su implementación y DEBEN
fallar antes de implementar.

**Organization**: Las tareas están agrupadas por historia de usuario. La Fase 8 extiende la US1
a plataformas legacy.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: se puede ejecutar en paralelo (toca otros archivos y no depende de tareas
  incompletas).
- **[Story]**: US1–US5, según spec.md.
- Las rutas son relativas a la raíz del repo (`/home/stealph/server-analytic`).

## Path Conventions

Es un proyecto Go único: `cmd/`, `internal/`, `pkg/`, `legacy/`, `dbbuilder/`, `testdata/` y
`tests/` en la raíz, según la sección "Project Structure" de plan.md. El módulo se llama
`server-analytic`. Todo el código que dependa del SO va en archivos `*_linux.go`,
`*_windows.go` y `*_darwin.go`, y cada uno tiene su stub `*_other.go` cuando aplique.

## Convenciones transversales (aplican a TODAS las tareas)

- `CGO_ENABLED=0` siempre. No se agrega ninguna dependencia fuera de la tabla de research.md
  sin justificarla.
- **Nunca** se importa `net/http`, `crypto/tls`, `net/smtp` ni `net/rpc` en nada que dependa
  `cmd/server-analytic`. `make verify-nonet` lo hace cumplir.
- **Ninguna** escritura a disco fuera de `internal/outfs`. **Ningún** `exec.Command` fuera de
  `internal/sysexec`.
- Los detectores leen el sistema **solo** a través de `internal/sysfs`, un FS enraizado que en
  los tests apunta a `testdata/<fixture>/`.
- Los textos de cara al usuario van en español y salen de `internal/i18n`.
- Las reglas tienen ids con el patrón `^SA-[A-Z]+-[A-Z0-9]+-[0-9]{3}$`.

---

## Phase 1: Setup (Shared Infrastructure)

**Purpose**: inicializar el proyecto, el toolchain, las dependencias, el lint y la CI.

- [X] T001 Verificar que `go version` reporte go1.27.x; si no, detenerse y pedir al usuario que instale Go 1.27. Luego ejecutar `go mod init server-analytic` y fijar `go 1.27` y `toolchain go1.27.<último patch>` en go.mod
- [X] T002 Crear el árbol de directorios de plan.md, con un `doc.go` de una línea por paquete: cmd/server-analytic/, cmd/server-analytic-db/, internal/{cli,engine/events,platform,outfs,sysexec,sysfs,inventory,vulndb,detectors,rules/packs,remediation/templates,findings,report/templates,fleet,ui/live,ui/guide,i18n,tools/outfscheck}/, internal/detectors/{ospackages,appdeps,ports,processes,malware,persistence,accounts,hardening,filesystem,patchlevel}/, pkg/reportschema/, legacy/, dbbuilder/sources/, schemas/, testdata/, tests/{integration,nonet,schema}/
- [X] T003 [P] Inicializar git (`git init`, si `git rev-parse --git-dir` falla) y crear .gitignore con: `bin/`, `dist/`, `*.exe`, `*.test`, `*.out`, `coverage.*`, `vendor/`, `server-analytic-out/`, `keys/*.key`, `.DS_Store`, `.idea/`, `.vscode/`, `*.swp`, `*.tmp`
- [X] T004 [P] Crear .golangci.yml con los linters govet, staticcheck, errcheck, gosec, revive, ineffassign, unused, bodyclose y misspell (locale US desactivado para los textos en español); excluir testdata/
- [X] T005 [P] Crear el Makefile base (sin menú todavía) con los objetivos `help` (lee los comentarios `## …`), `tools` (instala con `go install`, versiones fijadas, golangci-lint, staticcheck, govulncheck y goreleaser), `build`, `test`, `lint` y `vuln-check`, y `clean` con `CGO_ENABLED=0 -trimpath -ldflags "-s -w -buildid= -X server-analytic/internal/cli.version=$(VERSION) -X server-analytic/internal/vulndb.trustedPubKey=$(SA_DB_PUBKEY)"`
- [X] T006 Agregar las dependencias con `go get` (versiones estables más recientes) en go.mod/go.sum: github.com/google/osv-scalibr, github.com/shirou/gopsutil/v4, golang.org/x/sys, golang.org/x/term, golang.org/x/sync, go.etcd.io/bbolt, github.com/klauspost/compress, github.com/jedisct1/go-minisign, github.com/spf13/cobra, github.com/charmbracelet/bubbletea, github.com/charmbracelet/lipgloss, go.yaml.in/yaml/v3, howett.net/plist; solo para tests, github.com/santhosh-tekuri/jsonschema/v6
- [X] T007 Spike de YARA en Go puro (research R6). Evaluar Yargo de Sansec: licencia, API importable, `CGO_ENABLED=0` en linux/386 y linux/arm, y el porcentaje de reglas de YARA-Forge *core* que compila. Si no sirve, evaluar github.com/kgwinnup/go-yara; si tampoco, elegir el plan C (Aho-Corasick con github.com/petar-dambovaliev/aho-corasick). Documentar la decisión, las métricas y la versión fijada en specs/001-server-security-scanner/spike-yara.md y dejar una prueba mínima en internal/detectors/malware/spike_test.go que compile una regla con EICAR y haga match. **Bloquea T060–T061 y T124**
- [X] T008 [P] Crear .github/workflows/ci.yml con una matriz de `ubuntu-latest`, `ubuntu-24.04-arm`, `windows-2022` y `macos-14` que ejecute `make lint test vuln-check`; un job con QEMU que corra `GOARCH=386` y `GOARCH=arm GOARM=7` (`go test ./...`); y un job Linux que ejecute `make verify-nonet`

---

## Phase 2: Foundational (Blocking Prerequisites)

**Purpose**: modelo del reporte, eventos, escritura segura, ejecución segura, detección de
plataforma, motor de orquestación, lector de la base, remediación y CLI raíz.

**⚠️ CRITICAL**: ninguna historia puede empezar hasta terminar esta fase.

### Modelo y contratos

- [X] T009 Crear pkg/reportschema/ como **módulo propio** (pkg/reportschema/go.mod con `go 1.20` y sin dependencias), agregarlo con `require` y `replace ./pkg/reportschema` en el go.mod raíz, y definir los tipos de data-model.md en pkg/reportschema/types.go: `Report`, `Tool`, `Host`, `EOL`, `DomainResult`, `Finding`, `CVSS`, `Remediation`, `RemediationStep`, `Verification`, `Reference`, `Component`, `Summary`, `Diff`, `Warning` y `SkippedCheck`, con tags json `snake_case`. Constantes de enums: severity `critical|high|medium|low|info`; domain `os_packages|app_dependencies|network_ports|processes|malware|persistence|accounts|hardening|filesystem|patch_level`; DomainResult.status `done|partial|failed|skipped|not_applicable`; Scan.status `complete|partial|interrupted`; privilege `admin|limited`; exposure `network_exposed|local_only|none|unknown`; priority_band `P1|P2|P3|P4`; arch `amd64|arm64|386|arm`; environment `physical|vm|container|wsl|crostini|unknown`; distro_family `debian|rhel|suse|alpine|arch|amazon|oracle|generic` o null. Constante `SchemaVersion = "1.0.0"`. Sin generics ni APIs posteriores a Go 1.20
- [X] T010 [P] Copiar contracts/report.schema.json y contracts/live-events.schema.json a schemas/ y exponerlos con `//go:embed` en schemas/embed.go (`ReportSchema`, `LiveEventsSchema []byte`). En live-events, cambiar el `$ref` a `report.schema.json` para que resuelva desde el FS embebido
- [X] T011 [P] Crear el helper de validación tests/schema/validate.go (`ValidateReport(t, []byte)` y `ValidateEvent(t, []byte)` con jsonschema/v6) y tests/schema/schema_test.go, que valide los fixtures golden testdata/golden/report-minimal.json (válido) y report-invalid-*.json (inválidos: fingerprint que no tiene "hex, 64", título de más de 120 caracteres, hallazgo Medium sin remediación)

### Hallazgos y prioridad

- [X] T012 [P] Escribir los tests internal/findings/finding_test.go: el fingerprint es `sha256(rule_id | host_id | evidence_key)` en hex de 64; **no** incluye la versión instalada; el orden de severidad es critical>high>medium>low>info; al fusionar dos hallazgos con el mismo fingerprint se conserva la severidad más alta y se unen las referencias; un título de más de 120 caracteres se trunca con "…"
- [X] T013 Implementar internal/findings/finding.go: `NewFinding(ruleID, hostID, domain, severity, evidenceKey, evidence, …)`, `Fingerprint()`, `Merge()` y `SeverityRank()`, usando los tipos de pkg/reportschema
- [X] T014 [P] Escribir los tests internal/findings/priority_test.go con la fórmula R8: base Crítica 40, Alta 30, Media 20, Baja 10, Info 0; +20 si es KEV; +EPSS×15; +15 si `network_exposed`; +10 si hay un proceso activo; +10 si es malware o un proceso sospechoso confirmado; recorte a 100; bandas P1 ≥ 70, P2 50–69, P3 25–49, P4 < 25. Incluir casos límite en 24/25, 49/50 y 69/70
- [X] T015 Implementar internal/findings/priority.go (`Score(f) int` y `Band(score) string`)

### Eventos, escritura y ejecución segura

- [X] T016 [P] Implementar internal/engine/events/events.go con los tipos `Event` del contrato contracts/live-events.schema.json (`v=1`, `seq` monótono, `ts`, `type` ∈ scan_started|domain_started|finding|progress|warning|domain_finished|scan_finished) y internal/engine/events/bus.go (fan-out a N suscriptores con un buffer por suscriptor; un suscriptor lento no bloquea al resto, salvo el writer NDJSON, que es síncrono). Agregar un heartbeat `progress` cada 1 s y los tests en internal/engine/events/bus_test.go
- [X] T017 [P] Escribir los tests internal/outfs/outfs_test.go: rechaza rutas fuera de la raíz permitida (incluye `../` y symlinks que escapan); los archivos quedan con modo 0600 y los directorios con 0700 (en Unix); el lock con PID vivo devuelve `ErrLocked`; un lock huérfano (PID muerto) se reemplaza
- [X] T018 Implementar internal/outfs/outfs.go (`New(roots ...string)`, `Create`, `Append`, `WriteFileAtomic` (tmp + rename), `MkdirAll`, `Rename` y `RemoveAll`, todos validando la raíz), internal/outfs/lock.go (`<output-dir>/.lock` con PID y hostname) e internal/outfs/acl_windows.go (DACL que solo da acceso al usuario actual y a SYSTEM con `golang.org/x/sys/windows`)
- [X] T019 [P] Implementar el analizador internal/tools/outfscheck/analyzer.go (golang.org/x/tools/go/analysis), que reporta llamadas a `os.Create`, `os.WriteFile`, `os.Remove`, `os.RemoveAll`, `os.Rename`, `os.Mkdir*`, `os.OpenFile` con flags O_WRONLY/O_RDWR/O_CREATE/O_APPEND/O_TRUNC y `exec.Command`/`exec.CommandContext` fuera de los paquetes `internal/outfs` e `internal/sysexec`. Agregar su main en internal/tools/outfscheck/cmd/outfscheck/main.go, los tests con analysistest en internal/tools/outfscheck/analyzer_test.go y conectarlo a `make lint` en el Makefile
- [X] T020 [P] Escribir los tests internal/sysexec/sysexec_test.go: un comando que no está en la allowlist devuelve `ErrNotAllowed`; los argumentos tienen que coincidir con el patrón permitido; el timeout cancela el comando; el entorno es mínimo (`LANG=C`, `LC_ALL=C` y `PATH` fijo)
- [X] T021 Implementar internal/sysexec/sysexec.go y una allowlist por SO en internal/sysexec/allowlist_{linux,windows,darwin}.go, con ruta absoluta y patrón de argumentos de cada comando de research R9 (`/usr/bin/rpm -qa --qf …`, `/usr/bin/dpkg-query -W -f …`, `/usr/bin/systemctl list-unit-files --no-pager`, `/usr/sbin/nft list ruleset`, `/usr/sbin/iptables-save`, `/usr/sbin/lsof -nP -iTCP -sTCP:LISTEN`, `/usr/sbin/ioreg -rd1 -c IOPlatformExpertDevice`, `/usr/bin/dscl . -read /Groups/admin`, `/usr/bin/defaults read …`, `/usr/bin/csrutil status`, `/usr/sbin/spctl --status`, `/usr/bin/fdesetup status`, `C:\Windows\System32\auditpol.exe /get /category:*`, `C:\Windows\System32\netsh.exe advfirewall show allprofiles`). API: `Run(ctx, id string, args ...string) ([]byte, error)`

### Acceso al sistema y plataforma

- [X] T022 [P] Implementar internal/sysfs/sysfs.go: interfaz `FS` (ReadFile, ReadDir, Stat, Lstat, Readlink, Open y WalkDir) con raíz configurable; `Host()` apunta a `/` (o a `C:\` en Windows) y `Dir(path)` sirve para los tests. Limitar ReadFile a 64 MB por defecto. Agregar tests en internal/sysfs/sysfs_test.go
- [X] T023 [P] Escribir los tests internal/platform/osrelease_test.go con fixtures testdata/osrelease/{ubuntu-22.04,debian-12,rocky-9,alma-8,rhel-7,centos-6,ol-8,sles-15,opensuse-leap-15,alpine-3.20,amzn-2,amzn-2023,arch,fedora-40,unknown-distro}: el mapeo a `distro_family` debe dar debian, rhel, suse, alpine, arch, amazon, oracle (Fedora → rhel) y `generic` para la distribución desconocida, además del nombre de ecosistema OSV (por ejemplo `Debian:12`, `Ubuntu:22.04:LTS`, `Alpine:v3.20`, `Rocky Linux:9`, `AlmaLinux:8`, `Red Hat:enterprise_linux:7`, `SUSE:…`, `openSUSE:…`)
- [X] T024 Implementar internal/platform/osrelease.go (parseo de /etc/os-release con fallback a /etc/redhat-release, /etc/debian_version y /etc/alpine-release) e internal/platform/platform.go (struct `Host` → `reportschema.Host`, `Detect(fs sysfs.FS) (Host, error)`)
- [X] T025 [P] Implementar internal/platform/platform_linux.go con la versión del kernel (`/proc/sys/kernel/osrelease`); el entorno: contenedor si existe `/.dockerenv`, `/run/.containerenv` o `docker|kubepods|containerd` en `/proc/1/cgroup`; VM según `/sys/class/dmi/id/sys_vendor|product_name`; WSL si `microsoft` aparece en osrelease; Crostini si existe `/dev/.cros_milestone` o el usuario es `penguin`. Privilegio `admin` si euid == 0. `LowerPriority()` con setpriority(19) e ioprio_set(IDLE) usando x/sys/unix. `MachineID()` lee /etc/machine-id o /var/lib/dbus/machine-id
- [X] T026 [P] Implementar internal/platform/platform_windows.go con la versión mediante `RtlGetVersion` más `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` (ProductName, DisplayVersion, CurrentBuild, UBR); privilegio `admin` si el token está elevado; `LowerPriority()` con `SetPriorityClass(PROCESS_MODE_BACKGROUND_BEGIN)`; `MachineID()` lee `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`
- [X] T027 [P] Implementar internal/platform/platform_darwin.go con la versión desde /System/Library/CoreServices/SystemVersion.plist (howett.net/plist); privilegio `admin` si euid == 0; `LowerPriority()` con setpriority y `setiopolicy_np` por syscall (si falla, sigue sin error); `MachineID()` obtiene `IOPlatformUUID` mediante `sysexec` ioreg
- [X] T028 Implementar internal/platform/hostid.go: `HostID = hex(sha256("server-analytic:" + machineID))`, con fallback a hostname + MAC de la primera interfaz física no loopback (net.Interfaces es local y no abre sockets). El id crudo nunca se expone. Agregar tests en internal/platform/hostid_test.go (formato `^[0-9a-f]{64}$`, determinista)
- [X] T029 [P] Implementar internal/platform/minimums.go: `BelowMainMinimums(host) (bool, reason)`, que da verdadero con kernel < 3.2, Windows build < 14393 (Server 2016) o macOS < 13. Lo usan `doctor` y el arranque de `scan` para recomendar el binario legacy

### i18n, detectores y motor

- [X] T030 [P] Implementar internal/i18n/i18n.go con `T(key string, args ...any) string` sobre internal/i18n/es.yaml (embebido). Si falta una clave, el test falla. Agregar tests en internal/i18n/i18n_test.go que verifiquen que todas las claves usadas en el código (buscadas con regex `i18n.T\("…"`) existen en es.yaml
- [X] T031 Definir la interfaz en internal/detectors/detector.go: `type Detector interface { Domain() string; Applicable(env *Env) (ok bool, reason string); Run(ctx context.Context, env *Env, emit Emitter) error }`. `Env` contiene `Host`, `FS sysfs.FS`, `Exec *sysexec.Runner`, `Inventory *inventory.Result` (lazy, compartido), `DB *vulndb.DB` (puede ser nil), `Privilege`, `Options`, `Remediation *remediation.Engine` y `SkipCheck(domain, check, reason)`. `Emitter` tiene `Finding(f)`, `Progress(done, total)` y `Warning(code, msg)`. Agregar un registro en internal/detectors/registry.go
- [X] T032 Escribir los tests internal/engine/engine_test.go con detectores falsos. Las transiciones de dominio deben ser `pending → running → (done | partial | failed)`; `skipped` y `not_applicable` se asignan antes de ejecutar. Un timeout pasa el dominio a `partial` con `limited_by: ["timeout"]`. Un panic o error en un detector genera un `warning`, el dominio queda `failed` y el resto sigue. Cancelar el contexto (SIGINT simulado) da `status: interrupted`. Un dominio `not_applicable` **no** vuelve `partial` el Scan. Como máximo corren 2 detectores a la vez
- [X] T033 Implementar internal/engine/engine.go: `Run(ctx, env, detectors, opts) (*reportschema.Report, error)` con errgroup y un semáforo (2); `context.WithTimeout` por dominio (3m por defecto, 6m para malware, sin límite con `--full-disk`); manejo de SIGINT/SIGTERM con `signal.NotifyContext`; emisión de eventos al bus; `runtime.GOMAXPROCS(opts.CPUs)` (1 por defecto); y la llamada a `platform.LowerPriority()` al inicio

### Base de vulnerabilidades (lectura)

- [X] T034 [P] Implementar el generador de bundles de prueba internal/vulndb/vulndbtest/vulndbtest.go: `Build(t, Spec) (path string, pubKey string)` genera un par minisign efímero, un bbolt con buckets `pkg`/`win`/`meta`, los archivos eol, kev, epss y malware de contracts/vulndb-bundle.md, el manifest firmado y el tar `.sadb`. Opciones: `GeneratedAt` (para probar la antigüedad), `Tamper` y `FormatVersion`
- [X] T035 Escribir los tests internal/vulndb/bundle_test.go para las 5 reglas de aceptación de contracts/vulndb-bundle.md, en orden: firma inválida, format_version fuera de rango, `min_tool_version` mayor que la versión del binario, sha256 o size distintos y bbolt corrupto. Cada caso devuelve un error tipado con un mensaje i18n que nombra la verificación fallida. Con `GeneratedAt` de hace 8 días, `Stale() == true` y `AgeDays() == 8`
- [X] T036 Implementar internal/vulndb/bundle.go (`Open(path, pubKey)`: lee el tar y verifica en el orden del contrato), internal/vulndb/db.go (`DB` con un bbolt de solo lectura abierto desde `<data-dir>/vulndb/active/`; `Manifest()`, `AgeDays()`, `Stale()` con umbral de 7 días) e internal/vulndb/pubkey.go (`var trustedPubKey string`, inyectada por ldflags; si está vacía, `db import` falla con un mensaje claro)
- [X] T037 [P] Escribir los tests internal/vulndb/match_test.go: `Match(ecosystem, name, version)` devuelve las vulnerabilidades afectadas usando la comparación nativa del ecosistema (dpkg epoch:upstream-revision, rpm EVR, apk, semver, PEP 440 y Maven, mediante el paquete `semantic` de osv-scalibr); casos introduced, fixed y last_affected; enriquecimiento con KEV (bool), EPSS (float) y CVSS; `EOL(product, version)` lee eol.json; `WindowsMissing(product, build, ubr)` lee el bucket `win`
- [X] T038 Implementar internal/vulndb/match.go, internal/vulndb/enrich.go (KEV, EPSS, EOL) e internal/vulndb/windows.go para que pasen los tests de T037

### Inventario, remediación, reportes y CLI raíz

- [X] T039 Implementar internal/inventory/inventory.go: `Collect(ctx, env) (*Result, error)` ejecutado una sola vez por scan (con `sync.Once`). Usa osv-scalibr con los extractores de filesystem de los grupos OS (dpkg, rpm, apk, pacman, portage, nix, snap, flatpak, homebrew, kernel modules) y de lenguajes (Go binaries, npm, yarn, pnpm, Python, Java, Ruby, PHP, .NET, Rust) sobre la raíz de `env.FS`. Devuelve `Result{OS []Component, App []Component, FileOwner map[path]pkg}`, donde `FileOwner` se arma con las listas de archivos de dpkg (`/var/lib/dpkg/info/*.list`) y de rpm. Agregar tests con testdata/inventory/{debian,rocky,alpine,arch}/ en internal/inventory/inventory_test.go
- [X] T040 [P] Escribir los tests internal/remediation/remediation_test.go: `Render(ruleID, host, vars)` elige la variante `distro_family` exacta, luego la de `os_family` y, si no hay, la `generic` con `generic: true`; sustituye `{{.Package}}`, `{{.FixedVersion}}`, `{{.Path}}` y `{{.Port}}`; los comandos de RHEL ≤ 7 usan `yum` y los de RHEL ≥ 8 `dnf`; una regla inexistente da error
- [X] T041 Implementar internal/remediation/engine.go con la carga de todos los internal/remediation/templates/*.yaml embebidos. Cada entrada es `{rule_id, risk, verification{description, command}, variants: {debian|rhel|suse|alpine|arch|amazon|oracle|windows|darwin|generic: {steps: [{description, command, requires_admin, requires_reboot, notes}]}}}`
- [X] T042 [P] Implementar internal/report/ndjson.go: un suscriptor del bus que escribe cada evento como una línea JSON en `findings.ndjson` mediante `outfs.Append`, con `fsync` después de cada evento `finding` y de `scan_finished` (FR-018c). Agregar tests en internal/report/ndjson_test.go: cada línea valida contra `schemas.LiveEventsSchema` y los `seq` son consecutivos
- [X] T043 Implementar internal/report/aggregate.go: un suscriptor que arma el `reportschema.Report` (domains, findings, summary.by_severity, by_domain, max_severity) y calcula `exit_code`: 0 si no hay hallazgos o solo Info, 1 si el máximo es Baja, 2 Media, 3 Alta y 4 Crítica. Agregar tests en internal/report/aggregate_test.go
- [X] T044 Implementar la CLI raíz con cobra en internal/cli/root.go, con los flags globales de contracts/cli.md (`--output-dir` por defecto `./server-analytic-out`, `--data-dir` con su resolución por SO, `--plain`, `--no-color` que respeta `NO_COLOR`, `-q`) y `--version` (versión, flavor, commit y versión de la base cargada); cmd/server-analytic/main.go mapea los errores a los códigos 10 (uso) y 11 (ejecución)
- [X] T045 [P] Escribir el test de cero red estático tests/nonet/imports_test.go: ejecuta `go list -deps ./cmd/server-analytic` y falla si aparece `net/http`, `crypto/tls`, `net/smtp` o `net/rpc`. Agregar el objetivo `verify-nonet` al Makefile, que por ahora solo corre este test

**Checkpoint**: la base está lista. `go test ./...` pasa y `make lint verify-nonet` pasa.

---

## Phase 3: User Story 1 - Analizar un servidor y obtener los hallazgos priorizados (Priority: P1) 🎯 MVP

**Goal**: `server-analytic scan` analiza las 10 áreas en local y en solo lectura, muestra las
incidencias en vivo (Media o superior por defecto) con progreso, guarda NDJSON con fsync y
genera report.json, HTML, MD y SBOM con los hallazgos priorizados y su remediación.

**Independent Test**: quickstart.md §3, §4 y §5. En un contenedor con 6 problemas sembrados,
aparecen los 6 hallazgos con su severidad y evidencia, en vivo y en el reporte. El reporte
valida contra el esquema y tiene permisos 0600. El código de salida es igual a la severidad
máxima. SIGINT conserva lo hallado. Sin root, se declaran las verificaciones omitidas.

### Paquetes del SO (FR-008)

- [X] T046 [P] [US1] Escribir los tests internal/detectors/ospackages/ospackages_test.go con testdata/inventory/{debian,rocky,alpine,arch,amzn-2023}/ y vulndbtest. Un paquete vulnerable produce un Finding `SA-VULN-OS-001` con `evidence.component{name,version,ecosystem,purl,location}`, `fixed_version`, `vuln_id`, la severidad tomada de la base, `cvss` y `known_exploited`. El `evidence_key` es `paquete+vuln_id`. Si no hay base, el dominio queda `partial` con `limited_by: ["no_vulndb"]`. En modo `generic`, el gestor se detecta por presencia y el dominio lleva `limited_by: ["generic_mode"]`
- [X] T047 [US1] Implementar internal/detectors/ospackages/ospackages.go (inventario OS → `vulndb.Match` → findings; agrupar por paquete para la remediación) y la plantilla internal/remediation/templates/vuln-os.yaml con variantes debian (`apt-get install --only-upgrade {{.Package}}`), rhel (yum o dnf según la versión), suse (`zypper update`), alpine (`apk upgrade`), arch (`pacman -Syu`), amazon (`yum update --security` / dnf en AL2023), oracle y generic, cada una con su verificación (`dpkg-query -W -f='${Version}'`, `rpm -q`, `apk info -v`…)
- [X] T048 [P] [US1] Implementar el inventario de Windows en internal/inventory/inventory_windows.go: software de `HKLM\…\Uninstall` y `WOW6432Node` (DisplayName, DisplayVersion, Publisher) y hotfixes de `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\HotFix` y del registro de paquetes CBS; ecosistema `Windows`. Agregar tests con un fixture exportado (testdata/windows/uninstall.json) en internal/inventory/inventory_windows_test.go
- [X] T049 [P] [US1] Implementar el inventario de macOS en internal/inventory/inventory_darwin.go: apps de /Applications/*.app/Contents/Info.plist (CFBundleIdentifier, CFBundleShortVersionString) más homebrew mediante SCALIBR. Agregar tests con testdata/darwin/Applications/ en internal/inventory/inventory_darwin_test.go

### Dependencias de aplicaciones y SBOM (FR-009)

- [X] T050 [P] [US1] Escribir los tests internal/detectors/appdeps/appdeps_test.go con testdata/appdeps/ (package-lock.json, yarn.lock, requirements.txt, poetry.lock, go binary con buildinfo, pom.xml, Gemfile.lock, composer.lock, packages.lock.json y Cargo.lock con una versión vulnerable conocida cada uno). Se espera un Finding `SA-VULN-APP-001` con la ruta del lockfile en `location`. Rutas de búsqueda por defecto: /srv, /opt, /var/www, /home, /usr/local y C:\inetpub; se omiten `node_modules` anidados más allá de 6 niveles y montajes de red
- [X] T051 [US1] Implementar internal/detectors/appdeps/appdeps.go y la plantilla internal/remediation/templates/vuln-app.yaml con un comando por ecosistema (`npm install {{.Package}}@{{.FixedVersion}}`, `pip install '{{.Package}}>={{.FixedVersion}}'`, `go get {{.Package}}@v{{.FixedVersion}}`, `mvn versions:use-dep-version`, `bundle update {{.Package}}`, `composer require {{.Package}}:^{{.FixedVersion}}`, `dotnet add package {{.Package}} --version {{.FixedVersion}}`, `cargo update -p {{.Package}} --precise {{.FixedVersion}}`), indicando la ruta del proyecto
- [X] T052 [P] [US1] Implementar internal/report/sbom.go, que escribe `sbom.cdx.json` (CycloneDX 1.6) con todos los componentes del inventario (OS y apps) usando el conversor de osv-scalibr. Agregar tests en internal/report/sbom_test.go (JSON válido, `bomFormat: CycloneDX`, cantidad de componentes)

### Puertos (FR-010)

- [X] T053 [P] [US1] Escribir los tests internal/detectors/ports/ports_test.go con testdata/proc-net/ (tcp, tcp6, udp, udp6 y `/proc/<pid>/fd` simulados). Un socket LISTEN en `0.0.0.0` o `::` o en una IP no loopback da `exposure: network_exposed`, y en 127.0.0.1 o ::1 da `local_only`. Cada hallazgo incluye `protocol`, `address`, `port`, `pid`, `process_name`, `exe_path`, `user` y `firewall_allows?`. Los puertos de riesgo (23, 21, 111, 445, 2375, 3306, 5432, 5900, 6379, 9200, 11211, 27017) expuestos dan severidad Alta; otros servicios expuestos, Media; los locales, Info. El test confirma que **no se abre ningún socket** (no hay `net.Dial` en el paquete)
- [X] T054 [US1] Implementar internal/detectors/ports/ports.go (clasificación y reglas `SA-NET-EXP-001` servicio expuesto, `SA-NET-EXP-002` puerto de riesgo expuesto, `SA-NET-LOC-001` inventario local Info), internal/detectors/ports/listen_linux.go (parseo de /proc/net/* y mapeo de inode a pid), internal/detectors/ports/listen_other.go (gopsutil `net.Connections("all")` en Windows y macOS) e internal/detectors/ports/firewall_{linux,windows,darwin}.go (nft, iptables-save o firewalld/ufw según el SO; netsh y pf mediante sysexec, para decidir `firewall_allows`). Plantilla internal/remediation/templates/net.yaml (restringir el bind a 127.0.0.1, reglas de firewall por distro y con netsh)

### Procesos sospechosos (FR-011)

- [X] T055 [P] [US1] Escribir los tests internal/detectors/processes/processes_test.go con un árbol testdata/proc/<pid>/{exe→symlink,cmdline,status,comm}. Casos y razones (`evidence.reasons[]`): binario en /tmp → `temp_path`; exe `(deleted)` → `deleted_binary`; binario sin paquete dueño (usa `FileOwner`) → `unpackaged`; nombre `sshd` con ruta distinta de /usr/sbin/sshd o distancia de edición ≤ 2 con la lista (sshd, systemd, cron, svchost.exe, lsass.exe, csrss.exe, explorer.exe, launchd, kworker) → `masquerade`; hash en la base → `ioc_match` (Crítica); sin TTY y con conexiones ESTABLISHED salientes a puertos fuera de {53,80,123,443} → `suspicious_network`. La `cmdline` se trunca a 512 caracteres y se redactan los valores de `--password=`, `-p`, `token=` y `secret=`
- [X] T056 [US1] Implementar internal/detectors/processes/processes.go (gopsutil `process.Processes()`, sha256 del ejecutable con un límite de 100 MB, reglas `SA-PROC-SUS-001` a `SA-PROC-SUS-006` y severidad según la combinación de razones), internal/detectors/processes/deleted_linux.go y la plantilla internal/remediation/templates/proc.yaml (investigar con `ls -l /proc/<pid>/exe`, aislar, matar el proceso tras recolectar evidencia; con pasos equivalentes en Windows y macOS)

### Malware en archivos (FR-011a) — depende de T007

- [X] T057 [P] [US1] Escribir los tests internal/detectors/malware/malware_test.go con testdata/malware/: `eicar.com` (cadena EICAR estándar) en var/www/html → coincidencia `engine: hash` y `engine: yara`; un webshell PHP de prueba con `eval(base64_decode(` → `engine: heuristic`; un ELF de entropía > 7.2 en tmp → heurística; un archivo de más de 50 MB en home → se omite; un enlace a un montaje de red → no se sigue. Cada hallazgo tiene `path`, `sha256`, `size` y `match{engine,rule,source}`. La herramienta **no** borra ni mueve archivos (se verifica que el árbol quede igual)
- [X] T058 [US1] Implementar internal/detectors/malware/scope.go con las rutas por defecto (tmp, /dev/shm, /var/tmp, %TEMP%, /home/* y C:\Users\* hasta 50 MB por archivo, raíces web de /var/www, /srv y C:\inetpub y de los `root` o `DocumentRoot` encontrados en /etc/nginx y /etc/apache2|httpd, y los ejecutables de procesos y persistencia), con exclusión de pseudo-FS y montajes de red (según `/proc/self/mountinfo`: nfs, cifs, smbfs, fuse.sshfs, proc, sysfs, cgroup*, overlay de otros contenedores); y el modo `--full-disk` con una estimación previa (conteo rápido de archivos y bytes) y una confirmación interactiva o `--yes`
- [X] T059 [US1] Implementar internal/detectors/malware/hashset.go (set ordenado de SHA-256 desde `malware/hashes.bin` de la base, con búsqueda binaria) e internal/detectors/malware/heuristics.go (entropía de Shannon sobre ELF, PE y Mach-O en rutas temporales; patrones de webshell `eval(base64_decode(`, `assert($_POST`, `system($_GET`, `passthru(`, `shell_exec($_REQUEST`; reverse shells `bash -i >& /dev/tcp/`, `nc -e /bin/sh`, `python -c 'import socket,subprocess`)
- [X] T060 [US1] Implementar internal/detectors/malware/yara.go con el motor elegido en T007: compila `malware/rules.yar` de la base al inicio del dominio y escanea los primeros y los últimos 4 MB de cada archivo para las reglas de texto. Una regla que no compila se omite con un `warning` (sin abortar)
- [X] T061 [US1] Implementar internal/detectors/malware/malware.go: un pool de workers acotado (2), lectura con buffer, reglas `SA-MAL-HASH-001`, `SA-MAL-YARA-001` y `SA-MAL-HEUR-001`, y la plantilla internal/remediation/templates/malware.yaml (aislar sin borrar: `chmod 000` o mover a cuarentena **por el operador**, recolectar el hash, revisar procesos relacionados y escalar a respuesta a incidentes)

### Persistencia (FR-012)

- [X] T062 [P] [US1] Escribir los tests internal/detectors/persistence/persistence_test.go con testdata/persistence/{linux,windows,darwin}/: una unidad systemd en /etc/systemd/system que ejecuta /tmp/x → hallazgo; un crontab de usuario con `curl … | sh` → hallazgo; /etc/ld.so.preload no vacío → Crítica; un módulo de kernel cargado sin paquete dueño → Alta; un `authorized_keys` con `command=` → Media; una tarea programada XML con una acción en %TEMP% → hallazgo; una clave Run hacia AppData → hallazgo; un LaunchDaemon con ProgramArguments en /tmp → hallazgo. Cada uno tiene `mechanism`, `location`, `target` y `owner_package?`. Las entradas estándar con paquete dueño no generan hallazgo
- [X] T063 [US1] Implementar internal/detectors/persistence/persistence.go (reglas `SA-PERS-*-NNN` y plantilla internal/remediation/templates/persistence.yaml) e internal/detectors/persistence/linux.go (unidades y timers de systemd, /etc/crontab, /etc/cron.*, /var/spool/cron/*, rc.local, init.d, ld.so.preload, /proc/modules contra los módulos del paquete del kernel, /etc/profile.d y /etc/bash.bashrc)
- [X] T064 [P] [US1] Implementar internal/detectors/persistence/windows.go: servicios (`HKLM\SYSTEM\CurrentControlSet\Services`, con ImagePath fuera de Windows o Program Files), C:\Windows\System32\Tasks\** (XML), Run/RunOnce en HKLM y HKCU (todos los hives de HKU que se puedan cargar en lectura), Winlogon Shell/Userinit, las carpetas Startup y las suscripciones WMI (si hay un comando en la allowlist; si no, `SkipCheck`)
- [X] T065 [P] [US1] Implementar internal/detectors/persistence/darwin.go: /Library/LaunchAgents, /Library/LaunchDaemons y ~/Library/LaunchAgents (plist: ProgramArguments y RunAtLoad), y los login items (`/Library/Application Support/com.apple.backgroundtaskmanagementagent` si se puede leer; si no, `SkipCheck`)

### Cuentas y privilegios (FR-013)

- [X] T066 [P] [US1] Escribir los tests internal/detectors/accounts/accounts_test.go con testdata/accounts/: UID 0 distinto de root → Crítica `uid0`; un hash vacío en shadow → Alta `empty_password`; `ALL=(ALL) NOPASSWD: ALL` en sudoers.d → Media `nopasswd_sudo`; una llave ssh-rsa de 1024 bits o ssh-dss en authorized_keys → Media `weak_key`; una cuenta de servicio (UID < 1000) con shell interactivo → Baja. Sin root, shadow no se puede leer: se llama a `SkipCheck("accounts","shadow","requiere privilegios")` y el dominio sigue
- [X] T067 [US1] Implementar internal/detectors/accounts/accounts.go, internal/detectors/accounts/linux.go (passwd, shadow, group, sudoers y sudoers.d con includes, authorized_keys de todos los home) y la plantilla internal/remediation/templates/accounts.yaml (`passwd -l`, `usermod -s /usr/sbin/nologin`, editar con `visudo`, regenerar llaves ed25519)
- [X] T068 [P] [US1] Implementar internal/detectors/accounts/windows.go: miembros de Administrators con `NetLocalGroupGetMembers` (x/sys/windows, llamada a netapi32 por syscall), cuentas habilitadas con `PASSWD_NOTREQD` (`NetUserEnum` nivel 1) y Guest habilitado
- [X] T069 [P] [US1] Implementar internal/detectors/accounts/darwin.go: el grupo admin mediante `sysexec` dscl y la cuenta de invitado (`/Library/Preferences/com.apple.loginwindow.plist` GuestEnabled)

### Hardening estilo CIS (FR-014)

- [X] T070 [P] [US1] Escribir los tests internal/detectors/hardening/engine_test.go con un caso de éxito y uno de fallo para cada tipo de verificación: `file_regex` (`PermitRootLogin yes` en sshd_config falla), `file_perm` (/etc/shadow con 0644 falla), `sysctl` (`net.ipv4.ip_forward=1` falla), `service_state`, `registry_value` (Windows), `plist_value` (macOS), `command_output` (allowlist) y `package_absent` (telnet-server instalado falla). La evidencia trae `control_ref`, `check_type`, `target`, `expected` y `actual`. Una regla cuyo `applies_to` no coincide con el host no se evalúa
- [X] T071 [US1] Implementar internal/detectors/hardening/engine.go (carga de internal/rules/packs/*.yaml embebidos; esquema de regla `{id, cis_ref, title, severity, applies_to{os_family, distro_family[]}, check{type, …}, risk}`; la remediación se resuelve con `remediation.Engine` por `id`) e internal/detectors/hardening/checks_{common,linux,windows,darwin}.go
- [X] T072 [P] [US1] Crear internal/rules/packs/linux-common.yaml y internal/remediation/templates/hardening-linux.yaml con unas 60 reglas de nivel 1, todas con id propio `SA-HARD-LNX-NNN`, el número de control CIS como referencia y textos propios en español. Cubren SSH (PermitRootLogin, PasswordAuthentication, Protocol, Ciphers/MACs débiles, MaxAuthTries, X11Forwarding), firewall activo (nftables, iptables, firewalld o ufw), auditd, sysctl de red y ASLR (`ip_forward`, `rp_filter`, `accept_redirects`, `send_redirects`, `tcp_syncookies`, `kernel.randomize_va_space`), /tmp y /dev/shm con noexec, nosuid y nodev, servicios innecesarios (telnet, rsh, tftp, xinetd, avahi), permisos de passwd, shadow, group y gshadow, PASS_MAX_DAYS, umask y core dumps
- [X] T073 [P] [US1] Crear internal/rules/packs/{debian,rhel,suse,alpine}.yaml: unattended-upgrades o dnf-automatic, AppArmor o SELinux en modo enforcing, GPG check activo en los repos y paquetes inseguros específicos de cada distribución, con su remediación por familia en internal/remediation/templates/hardening-linux.yaml
- [X] T074 [P] [US1] Crear internal/rules/packs/windows.yaml e internal/remediation/templates/hardening-windows.yaml con unas 40 reglas `SA-HARD-WIN-NNN`: SMBv1 desactivado, RDP con NLA, LLMNR y NetBIOS desactivados, UAC, Windows Firewall con sus 3 perfiles activos, Defender en tiempo real activo, BitLocker en la unidad del sistema, política de auditoría (auditpol), política de contraseñas y bloqueo, Guest desactivado, autorun desactivado y PowerShell v2 ausente
- [X] T075 [P] [US1] Crear internal/rules/packs/macos.yaml e internal/remediation/templates/hardening-macos.yaml con unas 20 reglas `SA-HARD-MAC-NNN`: SIP (`csrutil status`), Gatekeeper (`spctl --status`), FileVault (`fdesetup status`), application firewall, actualizaciones automáticas, Remote Login (ssh) apagado si no se usa, AirDrop y compartir pantalla
- [X] T076 [US1] Escribir el test de lint de reglas internal/rules/packs_test.go: todas las reglas cumplen el patrón de id y tienen `cis_ref`, severidad válida, título en español de hasta 120 caracteres, `risk` no vacío y una plantilla de remediación con verificación para cada familia de su `applies_to`. Los ids son únicos

### Archivos y secretos (FR-015)

- [X] T077 [P] [US1] Escribir los tests internal/detectors/filesystem/filesystem_test.go con testdata/fs/: SUID en /usr/local/bin/helper sin paquete dueño → Alta `suid_unusual`; un SUID de /usr/bin/passwd que pertenece a un paquete → sin hallazgo; un archivo world-writable en /etc/cron.d → Alta `world_writable`; un `.env` con `AWS_SECRET_ACCESS_KEY=AKIA…` y un `id_rsa` sin passphrase → `secret_exposed`, con `secret{type,line,prefix(4),length}`. **Test de redacción**: el valor completo de cada secreto del fixture no aparece en la serialización JSON del Finding
- [X] T078 [US1] Implementar internal/detectors/filesystem/filesystem.go: un recorrido acotado de /usr, /bin, /sbin, /opt, /etc, /var/www, /srv y /home (sin pseudo-FS ni montajes de red), la detección de SUID/SGID contra `FileOwner` y una lista base, world-writable en rutas sensibles (/etc, /usr, /var/spool/cron, /etc/systemd), y secretos con regex en archivos de texto de hasta 1 MB (AWS AKIA/ASIA y secret, PEM `PRIVATE KEY`, GitHub `gh[pousr]_`, Slack `xox[baprs]-`, `password=`/`PASSWORD:` en .env, .ini y .yaml, conexiones `postgres://user:pass@`). Agregar internal/detectors/filesystem/redact.go y la plantilla internal/remediation/templates/filesystem.yaml

### Nivel de parches y fin de soporte (FR-016)

- [X] T079 [P] [US1] Escribir los tests internal/detectors/patchlevel/patchlevel_test.go: CentOS 7 con una base cuyo eol.json marca 2024-06-30 → Crítica `SA-PATCH-EOL-001`, con remediación "migrar a una versión con soporte"; existe /var/run/reboot-required → Media `reboot_required`; en RHEL, el kernel en ejecución es menor que el kernel instalado más reciente → Media; en Windows, un build+UBR por debajo del último de la base → Alta con los KB faltantes; en Windows, la clave `RebootPending` o `RebootRequired` → Media
- [X] T080 [US1] Implementar internal/detectors/patchlevel/patchlevel.go, internal/detectors/patchlevel/{linux,windows,darwin}.go y la plantilla internal/remediation/templates/patch.yaml (actualización completa por distro, `wusa`/Windows Update con los KB, `softwareupdate -ia`, y migración para EOL). Además, `host.eol` del reporte se llena desde este detector

### Privilegios, salida en vivo, reportes y CLI

- [X] T081 [US1] Implementar internal/engine/privilege.go: agrega las llamadas a `env.SkipCheck` en `report.skipped_for_privilege` y, si el privilegio es `limited`, agrega `limited_by: ["privilege"]` a los dominios afectados (FR-006). Agregar tests en internal/engine/privilege_test.go
- [X] T082 [P] [US1] Escribir los tests internal/ui/live/plain_test.go: con `--live-min-severity medium`, una incidencia Low no imprime línea pero sí incrementa el contador; el formato de línea es `[ALTA]    puertos     <título> (<evidencia principal>)` con las etiquetas en español (CRÍTICA, ALTA, MEDIA, BAJA, INFO); se imprime una línea `progreso: X/10 áreas, N hallazgos, hh:mm:ss` cada 5 s; sin TTY no hay secuencias ANSI; `--live-format=ndjson` emite líneas que validan contra el esquema
- [X] T083 [US1] Implementar internal/ui/live/plain.go (renderer de texto) e internal/ui/live/ndjson.go (stdout), ambos como suscriptores del bus
- [X] T084 [US1] Implementar internal/ui/live/tui.go con Bubble Tea y Lip Gloss: líneas de hallazgo arriba (con color por severidad, respetando `--no-color`), un panel fijo abajo con el estado por área (✓ hecho, ⟳ en curso con `items_done/items_total`, · pendiente, ⚠ parcial, ✗ fallido), contadores por severidad y tiempo transcurrido. Se refresca con cada evento y con el heartbeat de 1 s. Al terminar, se libera la pantalla y se imprime el resumen final
- [X] T085 [P] [US1] Implementar internal/report/json.go: escribe `report.json` con `encoding/json/v2` mediante `outfs.WriteFileAtomic` con modo 0600. Con `status: interrupted`, escribe lo agregado hasta ese momento. Solo incluye en `components_with_vulns` los componentes que tienen vulnerabilidades
- [X] T086 [P] [US1] Implementar internal/report/html.go y internal/report/templates/report.html.tmpl: un HTML **autocontenido** (CSS y JS inline, sin URLs externas) con resumen, tabla de hallazgos ordenada por prioridad, filtros por severidad y área (JS vanilla) y detalle desplegable con riesgo, pasos, comandos y verificación. Agregar también internal/report/markdown.go e internal/report/templates/report.md.tmpl
- [X] T087 [US1] Escribir los tests golden internal/report/report_test.go: a partir de un escenario con un hallazgo de cada dominio, `report.json` valida contra `schemas.ReportSchema`, el HTML no contiene `http://` ni `https://` en atributos `src` o `href` de recursos, los archivos quedan con modo 0600 y el secreto de prueba no aparece en ningún formato
- [X] T088 [US1] Implementar el comando `scan` en internal/cli/scan.go con todos los flags de contracts/cli.md (`--domains`, `--skip`, `--live-min-severity` (medium por defecto), `--live-format`, `--full-disk`, `--yes`, `--cpus`, `--timeout`, `--require-db`, `--formats`; `--no-diff` se acepta, sin efecto hasta la US2). Flujo: detectar la plataforma; si está por debajo de los mínimos, advertir y recomendar legacy; tomar el lock (código 12 si hay otro scan); verificar antes que el output-dir sea escribible y tenga espacio; abrir la base (warning si falta o tiene más de 7 días; código 13 con `--require-db`); crear el directorio `<hostname>-<timestamp>`; conectar el bus a ndjson, el renderer y el aggregate; ejecutar el engine; escribir los formatos; salir con `summary.exit_code`
- [X] T089 [P] [US1] Implementar el comando `report` en internal/cli/report.go (`--input report.json --formats html,md`; valida el esquema antes de regenerar)
- [X] T090 [P] [US1] Implementar el comando `doctor` en internal/cli/doctor.go: SO, distro y familia (y si se usa el modo genérico), arquitectura y entorno, privilegio con la lista de dominios que quedarán limitados, estado de la base, si el output-dir es escribible y su espacio libre, y la recomendación de legacy si `BelowMainMinimums`
- [X] T091 [US1] Registrar los 10 detectores en internal/detectors/registry.go en este orden (patch_level, accounts, network_ports, processes, persistence, os_packages, app_dependencies, hardening, filesystem, malware) para que los hallazgos rápidos y críticos aparezcan primero en vivo

### Integración de US1

- [X] T092 [US1] Crear tests/integration/Dockerfile.{debian12,ubuntu2404,rocky9,alma8,opensuse15,alpine320,amzn2023,arch,generic} (en generic, os-release se modifica a `ID=foolinux`) y tests/integration/seed.sh, que siembra los 6 problemas de quickstart.md §3 (paquete vulnerable fijado, `nc` copiado en /tmp/.x escuchando en 0.0.0.0:4444, SUID en /usr/local/bin/helper, EICAR en /var/www/html, `PermitRootLogin yes` y `.env` con una llave AWS falsa)
- [X] T093 [US1] Escribir tests/integration/scan_test.go (build tag `integration`): construye la imagen, copia el binario y un bundle de vulndbtest, corre `scan --plain` como root y verifica los 6 hallazgos, que la primera línea de progreso llegue en menos de 10 s (SC-002a), los permisos 0600, el esquema válido y el código de salida 3 o 4. También lo corre como usuario no root y verifica `privilege: limited` y `skipped_for_privilege` no vacío; en `generic`, verifica `distro_family: generic` y que el análisis termine
- [X] T094 [P] [US1] Escribir tests/integration/interrupt_test.go (tag `integration`): envía SIGINT a los 20 s y verifica que `findings.ndjson` tenga todos los hallazgos emitidos, que `report.json` tenga `status: interrupted` con las áreas sin terminar, y que no queden archivos fuera del output-dir
- [X] T095 [P] [US1] Escribir tests/nonet/strace_test.go (tags `integration,linux`): ejecuta el análisis completo bajo `unshare --net` y `strace -f -e trace=connect,bind,listen`, y verifica 0 llamadas sobre AF_INET o AF_INET6 (SC-003). Ampliar el objetivo `verify-nonet` del Makefile para que incluya este test

**Checkpoint**: la US1 funciona sola y es el MVP. `make test` y `go test -tags integration ./tests/...` pasan.

---

## Phase 4: User Story 2 - Seguir la guía de remediación paso a paso (Priority: P2)

**Goal**: plan de acción priorizado y agrupado, modo guiado de un hallazgo a la vez sin ejecutar
nada, historial y comparación nuevo/pendiente/resuelto.

**Independent Test**: quickstart.md §6. `guide` muestra el plan en orden P1→P4 con los
comandos de la distribución detectada. Tras corregir `PermitRootLogin` y volver a analizar,
`diff` muestra 1 resuelto y el resto pendientes. `TestRemediationCoverage` pasa.

- [X] T096 [P] [US2] Escribir los tests internal/findings/plan_test.go: el orden es `priority_band` ascendente, luego `priority_score` descendente, luego severidad y luego dominio; los hallazgos del mismo componente (por ejemplo 5 CVE de openssl) se agrupan en una sola acción que referencia los 5 fingerprints, con la prioridad máxima del grupo
- [X] T097 [US2] Implementar internal/findings/plan.go (`BuildActionPlan(findings) []Action`)
- [X] T098 [P] [US2] Escribir los tests internal/findings/diff_test.go: con conjuntos de fingerprints previos y actuales, se clasifican `new`, `pending` y `resolved`; un paquete actualizado que sigue vulnerable sigue `pending`, porque el fingerprint no incluye la versión
- [X] T099 [US2] Implementar internal/findings/diff.go (`Diff(prev, curr *reportschema.Report) reportschema.Diff` y marcado de `diff_status` en cada Finding)
- [X] T100 [US2] Implementar internal/report/history.go: guarda una copia de cada `report.json` en `<data-dir>/history/<timestamp>/report.json` mediante outfs, con rotación que conserva los últimos 10; `Previous(hostID)` devuelve el último análisis del mismo host. Agregar tests en internal/report/history_test.go
- [X] T101 [US2] Integrar el diff en internal/cli/scan.go: al terminar, salvo `--no-diff`, compara con `history.Previous`, llena `report.diff` y `diff_status` y muestra en el resumen final "resueltos N · pendientes N · nuevos N"
- [X] T102 [P] [US2] Implementar el comando `diff` en internal/cli/diff.go (sin argumentos, compara los dos más recientes del historial; con dos rutas, compara esos dos; `--format text|json`)
- [X] T103 [US2] Implementar internal/ui/guide/guide.go con Bubble Tea: un hallazgo o acción a la vez, con título, severidad, banda, riesgo, pasos numerados con su comando y verificación; teclas `→`/`n`, `←`/`p`, `r` (marcar revisado en `<data-dir>/guide-state.json` mediante outfs), `c` (copiar el comando al portapapeles con una secuencia OSC 52, sin ejecutar nada), `f` (filtrar por severidad o dominio) y `q`. Sin TTY, imprime el plan completo numerado. Agregar internal/ui/guide/guide_test.go con el modelo Bubble Tea probado mediante mensajes simulados
- [X] T104 [US2] Implementar el comando `guide` en internal/cli/guide.go (`--report`, por defecto el último del output-dir; `--min-severity`, por defecto medium)
- [X] T105 [P] [US2] Escribir el test internal/remediation/coverage_test.go (`TestRemediationCoverage`, SC-005): para cada regla de severidad Media o superior (de los rule packs y de los detectores que tienen reglas fijas), existe una variante de remediación con verificación para cada familia en la que la regla aplica (debian, rhel, suse, alpine, arch, amazon, oracle, windows, darwin); `generic` solo se acepta para el modo genérico
- [X] T106 [US2] Agregar a internal/report/templates/report.html.tmpl y report.md.tmpl la sección "Plan de acción" (acciones agrupadas por banda) y la sección "Cambios desde el análisis anterior" (resueltos, pendientes y nuevos)

**Checkpoint**: las US1 y US2 funcionan.

---

## Phase 5: User Story 3 - Gestionar la herramienta desde un menú (Priority: P3)

**Goal**: el menú `make` y los objetivos directos de construcción, validación, uso, distribución
y release, según contracts/makefile.md.

**Independent Test**: quickstart.md §1 y §2. `make` muestra el menú de 17 opciones. `make
build-all` genera 10 binarios con SHA256SUMS verificables. `make validate` pasa. Cada objetivo
funciona sin interacción.

- [X] T107 [US3] Crear scripts/menu.sh (POSIX sh) con el menú exacto de contracts/makefile.md (17 opciones más 0 = Salir, agrupadas en Construcción, Validación, Uso y Distribución). Lee la opción con `read`; una opción inválida muestra un aviso y repite; después de cada acción vuelve al menú; la opción 11 pide `INPUT` (Enter = último reporte) y la opción 13 pide `DIR`. En el Makefile, `menu` es el objetivo por defecto (`.DEFAULT_GOAL := menu`)
- [X] T108 [US3] Agregar al Makefile el objetivo `build-all`: genera dist/bin/server-analytic_<os>_<arch>[.exe] para linux/{amd64,arm64,386,arm(GOARM=7),arm(GOARM=6 → sufijo armv6)}, windows/{amd64,arm64,386} y darwin/{amd64,arm64}, más dist/bin/SHA256SUMS
- [X] T109 [US3] Agregar al Makefile los objetivos `test-integration` (`RUNTIME ?= docker`, corre `go test -tags integration ./tests/...`, con `TARGET=fleet` opcional), `validate` (test → lint → vuln-check → verify-nonet, se detiene en el primer fallo), `scan` (`ARGS`; propaga el código 0–4), `report` (Principio VIII: ejecuta `bin/server-analytic report --input $(INPUT) --formats $(FORMATS)`, con `FORMATS ?= html,md`; sin `INPUT` usa el `report.json` más reciente de `server-analytic-out/*/`, y si no hay ninguno falla con "No hay reportes: ejecute primero make scan o indique INPUT=…"), `guide`, `fleet` (falla con un mensaje si falta `DIR`) y `db-build` (`SA_DB_KEY`)
- [X] T110 [US3] Crear .goreleaser.yaml con **dos grupos de builds**, ambos con `CGO_ENABLED=0`, `-trimpath`, `mod_timestamp` y ldflags reproducibles (`-s -w -buildid=`):
  - `main`: los objetivos de T108;
  - `legacy`: `dir: legacy`, `gobinary: {{ .Env.GO_LEGACY }}` (go1.20.14), binario `server-analytic-legacy` y los 5 objetivos de T134.

  Además:
  - archives `server-analytic[-legacy]_<version>_<os>_<arch>`;
  - un **único** `checksums.txt` (SHA-256) que cubra main y legacy;
  - firma minisign de `checksums.txt` (`signs:` con `SA_SIGN_KEY`, que produce `checksums.txt.minisig`);
  - `sboms:` CycloneDX por archive para **todos** los artefactos: main con cyclonedx-gomod sobre el módulo raíz, legacy con cyclonedx-gomod sobre `legacy/`.

  El release falla si algún binario legacy no tiene su checksum, su firma (vía checksums) o su SBOM (Principio VII). Agregar al Makefile el objetivo `release`, que exige `validate` y `validate-legacy` exitosos, y una verificación posterior: `minisign -Vm dist/checksums.txt -P $(SA_SIGN_PUBKEY)` y `sha256sum -c` sobre todos los archivos
- [X] T111 [US3] Agregar al Makefile el objetivo `dist`, que arma dist/package/ con los binarios main y legacy (si existen), dist/db/latest.sadb (si existe, con un aviso si no), SHA256SUMS, SHA256SUMS.minisig, los SBOM `*.cdx.json` y docs/USO.md copiado como README-uso.md. Si hay binarios (main o legacy) sin firma o sin SBOM, falla con un mensaje en lugar de empaquetar
- [X] T112 [P] [US3] Escribir tests/make/menu_test.sh y su llamada desde tests/make/make_test.go (tag `integration`): `printf '0\n' | make` termina con 0; `printf '99\n0\n' | make` muestra "Opción inválida"; `make help` lista todos los objetivos de contracts/makefile.md, incluido `report`; `make fleet` sin DIR falla con un mensaje; `make report` sin INPUT y sin reportes previos falla con un mensaje; `make report INPUT=testdata/golden/report-minimal.json` genera el HTML y el MD

**Checkpoint**: las US1, US2 y US3 funcionan.

---

## Phase 6: User Story 4 - Consolidar los reportes de toda la flota (Priority: P4)

**Goal**: `server-analytic fleet <carpeta>` genera un ranking de riesgo, las vulnerabilidades
más extendidas y el avance entre rondas, sin red.

**Independent Test**: quickstart.md §7. Con reportes de 3 o más SO y uno corrupto, `fleet.html`
muestra el ranking y el top de vulnerabilidades, y el corrupto aparece en `rejected` con su
motivo. Con 200 reportes sintéticos, tarda menos de 2 min.

- [X] T113 [P] [US4] Escribir los tests internal/fleet/fleet_test.go con testdata/fleet/{round1,round2}/: 3 hosts (ubuntu, rocky y windows), un `report.json` truncado y uno con `schema_version: 2.0.0`. Casos: `inputs.processed == 6` y `rejected` lista los 2 inválidos con su motivo (FR-028); `hosts` va ordenado por `risk_score` descendente, donde `risk_score` es la suma de `priority_score` de los hallazgos abiertos de la última ronda más 50 por cada hallazgo P1; `top_vulns` va ordenado por `hosts_affected`; `trend` da new, pending y resolved por host entre round1 y round2; `os_distribution` es correcto
- [X] T114 [US4] Implementar internal/fleet/load.go: recorrido recursivo, lectura y validación en paralelo con un pool de `NumCPU` workers, aceptación de toda la serie MAJOR 1.x, y rechazos con su motivo sin abortar
- [X] T115 [US4] Implementar internal/fleet/aggregate.go: agrupación por `host_id`, rondas por subcarpeta o por fecha (`--rounds-by subdir|date`), risk_score, top_vulns, trend y os_distribution (estructura FleetView de data-model.md)
- [X] T116 [P] [US4] Implementar internal/fleet/render.go e internal/fleet/templates/fleet.html.tmpl (autocontenido, con ranking de hosts, top vulnerabilidades con KEV, avance por ronda, distribución por SO y la lista de rechazados) y escribir `fleet.json` mediante outfs
- [X] T117 [US4] Implementar el comando `fleet` en internal/cli/fleet.go (`<carpeta>`, `--output`, `--rounds-by`). Imprime en consola los procesados, los rechazados (con sus motivos) y el top 10 de hosts. Sale con 0 aunque haya rechazados y con 11 si no procesó ningún reporte
- [X] T118 [P] [US4] Escribir el test de volumen internal/fleet/fleet_bench_test.go (`TestFleet200Reports` y su benchmark): genera 200 reportes sintéticos de unos 2 MB y verifica que el total tarde menos de 2 min (SC-008) y que el ranking coincida con un cálculo de referencia en el test

**Checkpoint**: las US1 a US4 funcionan.

---

## Phase 7: User Story 5 - Base de vulnerabilidades actualizable sin conectar los servidores (Priority: P5)

**Goal**: `server-analytic-db` construye y firma el `.sadb` en una estación con internet, y
`server-analytic db import|verify|status` lo verifica y activa de forma atómica en el servidor.

**Independent Test**: quickstart.md §8. Un bundle válido se importa y el reporte muestra su
fecha. Un bundle alterado se rechaza con código 13 y la base anterior sigue activa. Con una base
de más de 7 días, aparece el aviso en vivo, en el resumen y con `vulndb.stale: true`.

### Lado del servidor

- [X] T119 [P] [US5] Escribir los tests internal/vulndb/activate_test.go: importar un bundle válido extrae en `<data-dir>/vulndb/.staging-<rand>`, verifica, renombra `active` a `previous` y el staging a `active`; un bundle alterado da error y `active` no cambia; `previous` se borra solo en la siguiente importación exitosa
- [X] T120 [US5] Implementar internal/vulndb/activate.go (`Import(path)` y `Verify(path)`) usando outfs para todas las escrituras
- [X] T121 [US5] Implementar internal/cli/db.go con los subcomandos `db status` (versión, fecha, antigüedad, fuentes, registros, `malware.hash_count`, `yara_rules_loaded`), `db import <archivo.sadb>` (código 13 si falla, con un mensaje en español que nombra la verificación fallida) y `db verify <archivo.sadb>`
- [X] T122 [P] [US5] Escribir el test internal/cli/stale_test.go (FR-031): con una base de 8 días, `scan` emite un evento `warning` `vulndb_stale` visible en vivo (texto "base desactualizada (8 días)"), el resumen final lo muestra y `report.json` tiene `vulndb.stale: true` y `age_days: 8`

### Lado de la estación (builder)

- [X] T123 [US5] Implementar cmd/server-analytic-db/main.go y dbbuilder/cli.go con cobra: `keygen --out <prefijo>` (par minisign: `<prefijo>.key` con 0600 y `<prefijo>.pub`), `build --out <archivo.sadb> --key <minisign.key> [--sources all|lista] [--cache-dir]` e `inspect <archivo.sadb>`. Este binario sí puede usar `net/http` (verify-nonet solo revisa `cmd/server-analytic`)
- [X] T124 [P] [US5] Implementar dbbuilder/sources/osv.go: descarga `https://osv-vulnerabilities.storage.googleapis.com/<ecosistema>/all.zip` para Debian, Ubuntu, Alpine, Red Hat, Rocky Linux, AlmaLinux, SUSE, openSUSE, Mageia, Wolfi, Go, npm, PyPI, Maven, RubyGems, Packagist, NuGet y crates.io, y normaliza a `{vuln_id, aliases, ranges, fixed_versions, severity, cvss, refs}`. Agregar tests con zips reducidos en testdata/dbbuilder/osv/
- [X] T125 [P] [US5] Implementar dbbuilder/sources/alas.go (updateinfo.xml de Amazon Linux 2 y 2023), dbbuilder/sources/elsa.go (OVAL de Oracle Linux) y dbbuilder/sources/arch.go (`https://security.archlinux.org/all.json`), con tests a partir de fixtures en testdata/dbbuilder/
- [X] T126 [P] [US5] Implementar dbbuilder/sources/msrc.go (API CVRF de MSRC: producto y build → KB, CVE y UBR corregido para Windows 10/11 y Server 2016/2019/2022/2025) con tests a partir de un fixture CVRF
- [X] T127 [P] [US5] Implementar dbbuilder/sources/kev.go (catálogo JSON de CISA KEV), dbbuilder/sources/epss.go (CSV diario de FIRST EPSS → epss.bin) y dbbuilder/sources/eol.go (endoflife.date para ubuntu, debian, rhel, centos, rocky, almalinux, sles, alpine, amazon-linux, oracle-linux, windows-server, windows y macos), con tests a partir de fixtures
- [X] T128 [P] [US5] Implementar dbbuilder/sources/malwarebazaar.go (exportación de SHA-256 de los últimos 24 meses, filtrada por tipo elf, exe, dll, macho, sh, php, js y ps1, más EICAR → hashes.bin ordenado) y dbbuilder/sources/yara.go (YARA-Forge core y signature-base; compila con el motor elegido en T007, descarta las reglas que no soporta, cuenta loaded y dropped, y registra atribución y licencia DRL 1.1 en el manifest)
- [X] T129 [US5] Implementar dbbuilder/build.go: construye `vulns.bbolt` con los buckets `pkg` (clave `<ecosistema>\x00<nombre>`), `win` y `meta`; comprime cada archivo con zstd; genera `manifest.json` con `format_version: 1`, `db_version: YYYYMMDD.N`, `generated_at`, `min_tool_version`, `sources[]` con su sha256 y licencia, `files[]` y `malware{}`; lo firma con minisign y empaqueta el tar `.sadb` según contracts/vulndb-bundle.md. Verifica que el bbolt descomprimido mida menos de 1 GB (límite de 32 bits) y, si no, falla
- [X] T130 [US5] Escribir el test de punta a punta dbbuilder/build_test.go: `build` con todas las fuentes desde fixtures locales (sin red, mediante una interfaz `Fetcher` inyectada), luego `db import` en un data-dir temporal y un `scan --domains os_packages` sobre testdata/inventory/debian; detecta la vulnerabilidad del fixture y el reporte muestra el `db_version` construido

**Checkpoint**: las US1 a US5 funcionan.

---

## Phase 8: Extensión de US1 — Plataformas legacy (Q4 de la spec, research R1)

**Goal**: el binario `server-analytic-legacy` (Go 1.20) analiza CentOS 6, Windows 7 / Server
2008 R2–2012 R2 y macOS 10.13–12 con un alcance reducido, y genera un `report.json` compatible.

**Independent Test**: `make build-legacy` con Go 1.20 genera los 5 binarios. En un contenedor
con un rootfs de CentOS 6 (`chroot`) o una VM, el reporte valida contra el esquema, con
`tool.flavor: legacy`, el hallazgo Crítico de EOL y los dominios no implementados como
`not_applicable` con `limited_by: ["os_unsupported"]`.

- [X] T131 [US1] Crear legacy/go.mod (`module server-analytic/legacy`, `go 1.20`, `require server-analytic/pkg/reportschema` con `replace ../pkg/reportschema`) y fijar versiones de go.etcd.io/bbolt, klauspost/compress y go-minisign compatibles con Go 1.20 (bbolt v1.3.x, compress v1.17.x o la última que declare go ≤ 1.20)
- [X] T132 [US1] Implementar legacy/internal/scan/{packages,ports,processes,accounts,persistence,filesystem,eol}.go: paquetes con `rpm -qa --qf '%{NAME}\t%{EPOCH}:%{VERSION}-%{RELEASE}\n'`, `dpkg-query -W` o el registro Uninstall (allowlist propia, solo lectura); puertos desde /proc/net o `netstat -ano` en Windows; procesos desde /proc o con `tasklist /fo csv`; cuentas, persistencia básica y SUID; y el hallazgo Crítico de EOL. Agregar sus tests con los fixtures existentes de testdata/
- [X] T133 [US1] Implementar legacy/internal/vulndb/ (lectura y verificación del mismo `.sadb` con la comparación de versiones rpm y dpkg propia, sin depender de osv-scalibr) y legacy/cmd/server-analytic-legacy/main.go (`scan` con salida simple, `db status`, `db import`, `report --formats md` y `doctor`). Escribe `report.json` con `tool.flavor: legacy`. Al inicio de cada ejecución imprime "ADVERTENCIA: toolchain sin soporte de seguridad: use este binario solo en sistemas que no puedan ejecutar el flavor main" y agrega a `report.warnings` el código `legacy_toolchain_unsupported` (FR-005b, constitución v1.1.0+). Agregar un test que verifique la advertencia en stdout y en el reporte
- [X] T134 [US1] Agregar al Makefile el objetivo `build-legacy` (`GO_LEGACY ?= go1.20.14`, toolchain descargable con `golang.org/dl/go1.20.14`): genera dist/bin/server-analytic-legacy_{linux_amd64,linux_386,windows_amd64.exe,windows_386.exe,darwin_amd64}, regenera dist/bin/SHA256SUMS cubriendo main y legacy, lo **firma** con minisign si `SA_SIGN_KEY` está definida (dist/bin/SHA256SUMS.minisig) y genera dist/bin/server-analytic-legacy.cdx.json (SBOM de `legacy/` con cyclonedx-gomod). Si falta `SA_SIGN_KEY`, imprime "binarios legacy SIN firmar: no distribuir" y `make dist` se niega a empaquetarlos. Agregar el objetivo `validate-legacy`, según la "Excepción del flavor legacy" de la constitución v1.2.0:
  1. test, `go vet`, `staticcheck` y `gosec` sobre `legacy/` con `GO_LEGACY`, sin excepción;
  2. `verify-nonet` y `outfscheck` también sobre `legacy/` (Principios I y III, sin excepción);
  3. `govulncheck -json ./...` en `legacy/`, guardado en `legacy/govulncheck.json`;
  4. el script scripts/legacy-triage.sh, que **falla** si un hallazgo alcanzable no está aceptado como "alcanzable, no explotable" (con análisis, mitigación y `traza-sha` vigente), si figura en CISA KEV (`KEV_JSON`), si su traza toca la verificación de firma o código de red, si `legacy/SECURITY-TRIAGE.md` no clasifica cada id, o si falta la línea `Revisado por: <nombre> — <fecha AAAA-MM-DD>` posterior a la última modificación de `go.sum` legacy.

  Crear también la plantilla inicial legacy/SECURITY-TRIAGE.md. Agregar un job legacy a .github/workflows/ci.yml que use Go 1.20 para compilar y probar `legacy/` y valide un reporte legacy contra el esquema

---

## Phase 9: Polish & Cross-Cutting Concerns

- [X] T135 [P] Escribir docs/USO.md en español: copiar a un servidor, `db import`, `scan`, leer la salida en vivo, `guide`, `diff`, recoger reportes y usar `fleet`; elegir entre el binario main y el legacy; ChromeOS (requiere el entorno Linux / Crostini); códigos de salida; tabla de compatibilidad
- [X] T136 [P] Escribir docs/ARQUITECTURA.md (eventos, detectores, outfs/sysexec/sysfs y garantías de los Principios I y III) y docs/AGREGAR-REGLAS.md (cómo escribir una regla YAML de hardening y su remediación, y cómo probarla con fixtures)
- [X] T137 [P] Escribir README.md con la descripción, la instalación desde el release, la verificación de firma (minisign) y los enlaces a docs/
- [X] T138 Escribir el benchmark tests/perf/scan_bench_test.go: un análisis completo sobre un árbol sintético de 2 000 paquetes y 50 000 archivos debe terminar en menos de 10 min con `--cpus 1` (SC-002) y con memoria pico por debajo de 512 MB (o 256 MB con `GOARCH=386`). Perfilar con pprof y optimizar los detectores que excedan su parte del presupuesto
- [X] T139 Ejecutar `make validate` y corregir todos los hallazgos de severidad alta de gosec y govulncheck. Documentar las excepciones justificadas (`//nolint:gosec // motivo`) en docs/ARQUITECTURA.md
- [X] T140 Agregar el workflow .github/workflows/nightly.yml: `make test-integration` en las 9 distribuciones, QEMU para 386 y arm, runners de Windows Server 2022 y macOS 14, y un job manual para los binarios legacy en VMs de CentOS 6 y Windows Server 2012 R2 (SC-007)
- [X] T141 Ejecutar a mano todos los escenarios de specs/001-server-security-scanner/quickstart.md (§0–§9) y registrar el resultado (pasa o falla, con evidencia) en specs/001-server-security-scanner/validation.md

---

## Dependencies & Execution Order

### Phase Dependencies

- **Setup (Fase 1)**: no tiene dependencias. T001 bloquea todo el resto (necesita Go 1.27). T007
  (spike de YARA) bloquea T060, T061 y T128.
- **Foundational (Fase 2)**: depende de Setup y **bloquea todas las historias**.
- **US1 (Fase 3)**: depende de Foundational. Es el MVP.
- **US2 (Fase 4)**: depende de Foundational. Usa los hallazgos que produce la US1 para probarse
  de punta a punta, pero `plan.go`, `diff.go` y `history.go` se pueden desarrollar con fixtures
  en paralelo a la US1.
- **US3 (Fase 5)**: depende de Foundational (Makefile base de T005). Los objetivos `scan`,
  `guide` y `fleet` invocan comandos de la US1, la US2 y la US4, pero su test solo verifica el
  menú y la invocación.
- **US4 (Fase 6)**: depende de Foundational (pkg/reportschema y schemas). Se prueba con reportes
  fixture, sin necesidad de la US1.
- **US5 (Fase 7)**: depende de Foundational (lectura de la base en T034–T038). T128 depende de
  T007.
- **Legacy (Fase 8)**: depende de T009 (reportschema compatible con Go 1.20) y de las plantillas
  de detección de la US1 como referencia.
- **Polish (Fase 9)**: depende de que estén todas las historias.

### Dentro de cada historia

- Los tests ([P], primero) DEBEN fallar antes de implementar.
- Los detectores son independientes entre sí (paquetes distintos), así que sus pares
  test+implementación pueden ir en paralelo.
- Las plantillas de remediación de cada detector van en la misma tarea que el detector, en un
  archivo YAML propio, sin conflicto.
- T088 (`scan`) va después de T081–T087. T091 (registro) va después de todos los detectores.

### Parallel Opportunities

- **Setup**: T003, T004, T005 y T008 en paralelo; T007 en paralelo con todo lo de la Fase 2 que
  no sea malware.
- **Foundational**: T010–T011, T012, T014, T016, T017, T019, T020, T022, T023, T025–T027, T029,
  T030, T034, T037, T040, T042 y T045 son [P].
- **US1**: los 10 dominios en paralelo:
  - {T046→T047}, {T050→T051}, {T053→T054}, {T055→T056}, {T057→T058–T061};
  - {T062→T063, T064, T065}, {T066→T067, T068, T069}, {T070→T071; T072–T075 [P]};
  - {T077→T078}, {T079→T080}.
- **US4** y **US5** se pueden desarrollar en paralelo con la US1, porque no comparten archivos.

---

## Parallel Example: User Story 1

```bash
# Tests de los 10 dominios a la vez (cada uno en su paquete):
Task: "T046 Tests ospackages en internal/detectors/ospackages/ospackages_test.go"
Task: "T053 Tests ports en internal/detectors/ports/ports_test.go"
Task: "T055 Tests processes en internal/detectors/processes/processes_test.go"
Task: "T062 Tests persistence en internal/detectors/persistence/persistence_test.go"
Task: "T066 Tests accounts en internal/detectors/accounts/accounts_test.go"
Task: "T070 Tests motor hardening en internal/detectors/hardening/engine_test.go"
Task: "T077 Tests filesystem en internal/detectors/filesystem/filesystem_test.go"
Task: "T079 Tests patchlevel en internal/detectors/patchlevel/patchlevel_test.go"

# Rule packs de hardening en paralelo:
Task: "T072 internal/rules/packs/linux-common.yaml"
Task: "T073 internal/rules/packs/{debian,rhel,suse,alpine}.yaml"
Task: "T074 internal/rules/packs/windows.yaml"
Task: "T075 internal/rules/packs/macos.yaml"

# Renderers y formatos de reporte:
Task: "T085 internal/report/json.go"
Task: "T086 internal/report/html.go + templates"
```

## Parallel Example: User Story 5

```bash
Task: "T124 dbbuilder/sources/osv.go"
Task: "T125 dbbuilder/sources/{alas,elsa,arch}.go"
Task: "T126 dbbuilder/sources/msrc.go"
Task: "T127 dbbuilder/sources/{kev,epss,eol}.go"
Task: "T128 dbbuilder/sources/{malwarebazaar,yara}.go"
```

---

## Implementation Strategy

### MVP primero (US1)

1. Fase 1: Setup (instalar Go 1.27 → T001; spike de YARA → T007).
2. Fase 2: Foundational.
3. Fase 3: US1 completa. La aclaración Q3 exige los 10 dominios, así que el MVP **no** se recorta
   por dominio.
4. **Validar**: quickstart.md §3, §4 y §5, más `verify-nonet`.

Para el MVP, la base de vulnerabilidades sale de `vulndbtest` en las pruebas. Para el uso real
se necesita la US5 (el builder). Si se quiere usar en servidores reales antes de terminar todo,
se puede adelantar T119–T130 justo después de la US1.

### Entrega incremental

1. Setup + Foundational.
2. US1 → validar → **MVP**.
3. US5 (base real) → validar. Se recomienda adelantarla para el primer despliegue piloto.
4. US2 (guía y diff) → validar.
5. US3 (menú, build-all y release) → validar.
6. US4 (flota) → validar con los reportes del piloto.
7. Fase 8 (legacy) → validar en VMs viejas.
8. Polish.

### Estrategia en paralelo (varios desarrolladores o agentes)

Después de Foundational:

- A: dominios de US1 del lado Linux (ospackages, ports, processes, filesystem).
- B: persistence, accounts y hardening (las 3 plataformas).
- C: malware (tras el spike) y patchlevel.
- D: US5 (builder).
- E: US4 (fleet) y US3 (Makefile y release).

---

## Notes

- [P] significa archivos distintos y sin dependencias pendientes.
- Las restricciones de data-model.md (por ejemplo: título de 120 caracteres como máximo,
  fingerprint de 64 caracteres hex, remediación y verificación obligatorias para severidad Media
  o superior, `reason` obligatorio en los dominios `partial`, `failed`, `skipped` y
  `not_applicable`) las hace cumplir el JSON Schema (T010–T011) y se validan en T087.
- Hacer un commit después de cada tarea o grupo lógico. Detenerse en cada checkpoint para
  validar.
- Si una tarea necesita una dependencia que no está en research.md, documentar la justificación
  en research.md antes de agregarla (Principio VII).
