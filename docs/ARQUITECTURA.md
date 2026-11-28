# Arquitectura

## Flujo de un análisis

```text
cli/scan ─► platform.Detect ─► outfs (lock, directorio de salida) ─► vulndb.OpenActive
        ─► engine.Run(detectores) ──eventos──► bus ─┬─► report.NDJSONWriter (fsync)
                                                  ├─► report.Aggregator ─► report.json / html / md / sbom
                                                  └─► ui/live (TUI Bubble Tea | texto | ndjson)
```

- **Detectores** (`internal/detectors/*`): uno por dominio. Implementan
  `Domain()`, `Applicable(env)` y `Run(ctx, env, emit)`. Reciben un `Env` con la plataforma, un FS
  de solo lectura (`sysfs`), la lista cerrada de comandos (`sysexec`), el inventario
  compartido, la base y el motor de remediación.
- **Motor** (`internal/engine`):
  - corre 2 detectores en paralelo, con timeout por dominio (3 min; malware 6 min);
  - recupera los pánicos y respeta la interrupción (SIGINT/SIGTERM);
  - aplica `GOMAXPROCS=--cpus` y baja la prioridad de CPU e IO;
  - deduplica los hallazgos por fingerprint.
- **Eventos** (`internal/engine/events`): `scan_started`, `domain_started`, `finding`,
  `progress` (cada 1 s), `warning`, `domain_finished`, `scan_finished`. El contrato está en
  `schemas/live-events.schema.json`.
- **Hallazgos** (`internal/findings`):
  - fingerprint = `sha256(rule_id | host_id | evidence_key)`;
  - prioridad de 0 a 100 en bandas P1–P4;
  - plan de acción agrupado por componente;
  - diff resueltos/pendientes/nuevos.
- **Remediación** (`internal/remediation` y `internal/rules/packs`): plantillas YAML por
  `rule_id` con variantes por familia (debian, rhel, suse, alpine, arch, amazon, oracle,
  windows, darwin, linux, generic).

## Garantías de la constitución y cómo se verifican

| Principio | Garantía | Verificación automática |
|-----------|----------|-------------------------|
| I. Sin red | El escáner no importa `net/http`, `crypto/tls`, `net/smtp` ni `net/rpc`. Los puertos se enumeran leyendo tablas del kernel, sin conectar | `tests/nonet/imports_test.go` (grafo de imports); `tests/nonet/strace_test.go`: análisis completo bajo `strace` y `unshare --net`, con 0 `connect`/`bind`/`listen` en AF_INET/AF_INET6 |
| I. Sin red | Solo `server-analytic-db` (la estación) usa la red | El builder vive en `dbbuilder/` y `cmd/server-analytic-db` |
| I. Consola local (v3.0.0) | El binario del análisis sigue sin `net/http`. Solo `server-analytic-console` escucha, en 127.0.0.1, y solo se conecta al proveedor de IA configurado. No arrastra `apply`, `sysexec` ni los detectores | `TestNoNetworkImports` (sin cambios), `TestConsoleImports`, `TestNoNetInSharedPackages`; `tests/nonet/console_strace_test.go`: bajo `strace`, `bind`/`listen`/`connect` solo en loopback, y sin IA ningún `connect` |
| III. Solo lectura | Todas las escrituras pasan por `internal/outfs` (raíces permitidas, 0600/0700, ACL en Windows) | El analizador `internal/tools/outfscheck` falla si aparece `os.Create`, `os.WriteFile`, `os.Remove`, `exec.Command`, etc. fuera de `outfs` o `sysexec` (`make lint`) |
| III. Solo lectura | Los comandos externos se ejecutan solo desde una lista cerrada (`internal/sysexec/allowlist_*.go`) | Ruta absoluta, regex de argumentos, entorno mínimo y timeout; tiene pruebas propias |
| VII. Supply chain | Pocas dependencias, sin cgo, binarios reproducibles y firmados | `make validate` (vet, outfscheck, staticcheck, golangci-lint, govulncheck); GoReleaser con checksums, minisign y SBOM |

## Decisiones de implementación relevantes

- **Inventario propio en lugar de los extractores de SCALIBR.** Esos extractores enlazan
  `net/http` de forma transitiva. De SCALIBR solo se usa `semantic` (comparación de versiones).
  Ver research.md, sección "Revisiones durante la implementación".
- **Base `.sadb`:**
  - bbolt con buckets `pkg` (id y rangos por paquete), `vuln` (metadatos una vez por
    vulnerabilidad), `win` (KB por build) y `meta`;
  - compactada y comprimida con zstd;
  - firmada con minisign (ed25519).
  - La base de Ubuntu pasó de 4 GB a 10 MB comprimidos con este formato.
- **Vulnerabilidades sin corrección publicada:** se agrupan en un hallazgo por paquete
  (`SA-VULN-OS-003`) para que el plan siga siendo accionable. Las corregibles van una por una.
- **Dependencia `golang.org/x/mod`** (directa): x/mod: dirhash h1 y escape de rutas de módulos para verificar la caché de Go (spec 006, research R5).
- **Kernels instalados que no están en ejecución:** no se evalúan uno por uno. Generan un único
  hallazgo de limpieza (`SA-VULN-OS-002`).

## Excepciones de análisis estático justificadas

| Herramienta / regla | Dónde | Motivo |
|---------------------|-------|--------|
| gosec G115 | `cli/scan.go` (UUIDv7) | Truncamiento intencional a bytes del timestamp |
| gosec G115 | `cli/fsutil_unix.go`, `vulndb/db.go`, `ports/firewall.go` | Conversiones con rango validado justo antes |
| outfscheck (excepción explícita) | `internal/apply` | Único paquete autorizado a ejecutar comandos y mover archivos fuera de outfs: modo Apply (constitución III v2.0.0). Solo lo importa `internal/cli/fix_apply.go`; ningún paquete del análisis depende de él (`tests/nonet/apply_imports_test.go`) |
| outfscheck (excepción explícita) | `internal/desktop` | Integraciones de escritorio (constitución III, v2.1): registra/quita el enlace "Resolver" y abre la terminal. Solo lo importa `internal/cli/fix_link.go` (`tests/nonet`, `TestScanDoesNotImportDesktop`) |
| gosec G304 (excluida en `.golangci.yml`) | Detectores | Leer archivos con ruta variable es el propósito del escáner; toda lectura pasa por `sysfs`, en solo lectura |

## Empaquetado (`make package`)

`scripts/package.sh` ejecuta 6 etapas en orden fijo; cualquier falla detiene todo y deja el zip
anterior intacto:

1. **keys**: crea `keys/sa-db` y `keys/sa-release` si faltan; nunca los sobrescribe.
2. **database**: reconstruye `dist/db/latest.sadb` si tiene más de 7 días y la importa en
   `dist/.work/data` (el resto de etapas leen su `kev.json`).
3. **validate**: por defecto **ligera** — tests unitarios, `go vet` + outfscheck y cero red
   (constitución I), más govulncheck. El sello `dist/.state/validated` (hash de fuentes y versiones
   de las herramientas) permite saltar tests/vet/cero-red si nada cambió; govulncheck se ejecuta
   siempre. Con `SA_PKG_FULL_VALIDATION=1` corre además el lint estricto (golangci/staticcheck) y las
   pruebas en contenedores (subconjunto `debian,rocky,alpine,arch`, o `SA_DISTROS=…` para elegir),
   para un release real. El `.zip` es idéntico en ambos casos.
4. **build**: 10 binarios main y 10 de consola.
5. **sign**: staging, un SBOM CycloneDX por binario, `SHA256SUMS` y su firma con `sa-release`.
6. **zip**: rechaza el paquete si contiene un `*.key`; zip atómico (`.tmp` + `mv`).

La salida de las herramientas va a `dist/logs/<etapa>.log`; la pantalla solo muestra una línea
por etapa, en inglés.

## Progreso y plan de soluciones (specs/003)

- **Progreso**: `internal/engine/progress.Estimator` se engancha al bus
  (`Bus.SetProgressDecorator`) y completa cada evento `progress` con `percent` (monótono),
  `eta_ms` (desde el 25 % y 3 s, suavizada) y `current_domain`. Los pesos por dominio salen de
  las duraciones del último análisis del host (o de una tabla por defecto). La TUI dibuja la
  barra; el modo texto agrega el porcentaje.
- **Plan de soluciones**: `pkg/reportschema/fixplan` (módulo aparte) agrupa
  los hallazgos por acción: `pkg:<nombre>` (vulnerabilidades y malware atribuido al paquete por
  el inventario), `dep:` (dependencias de aplicación, también por la ruta del malware),
  `quarantine:<dir>`, `port:`, `config:<archivo>`, `patch:` y `finding:` (individual). Los
  paquetes que solo tienen vulnerabilidades sin corrección publicada se juntan en una solución
  informativa al final. El ID `FIX-XXXXXX` es estable entre análisis (sha256 de la clave).
  `report.json` 1.1.0 lo guarda en `fix_plan`, con la recapitulación contra el último análisis
  completo del historial.
- **Flujo `fix`**: `internal/cli/fix.go` (lista, detalle, marcas) → `internal/ui/fixui`
  (Bubble Tea; la confirmación se escribe en la vista) → la CLI ejecuta `internal/apply` fuera
  de la vista para mostrar la salida del gestor en vivo.
- **Apply** (`internal/apply`): acciones tipadas en Go con argv fijo y binarios resueltos a
  ruta absoluta en rutas del sistema; nombres de paquete validados contra el inventario y una
  regex estricta; cuarentena con `Lstat`, hash y movimiento verificado; registro append-only
  0600; re-análisis en memoria de los dominios de la solución (no entra al historial).

| Acción | Familias aplicables hoy | Verificación |
|--------|-------------------------|--------------|
| `upgrade`, `reinstall` | debian, rhel, oracle, amazon, fedora, suse, alpine, arch | `tests/integration/apply_test.go` (contenedores) |
| `upgrade` (brew / winget) | darwin, windows: implementado, **solo guía** hasta que pase el job `apply` de CI | `tests/applyci` |
| `quarantine` | todas | `internal/apply/apply_test.go` y `TestApply` |
| resto | ninguna (solo guía, con motivo) | — |

## Enlace "Resolver" (specs/004, Linux)

```text
report.html  [Resolver] → copia el comando + location.href = server-analytic://fix/<ID>?host=<host_id>
escritorio   → server-analytic-fix.desktop → server-analytic fix --from-link <url> --output-dir … --data-dir …
--from-link  → regex exacta (si no: link.log y nada más) → abre terminal (argv, sin shell)
terminal     → fix --link-session <ID> <host>: host ≠ equipo → se niega · candado por solución ·
               sudo server-analytic fix <ID> --wait  → vista + Apply con sus salvaguardas
```

- `internal/desktop` (solo Linux; stubs en otros sistemas): `ParseLink`, `Register` y
  `Unregister` (escriben el `.desktop` y una línea de `mimeapps.list` con `outfs`, y anotan lo
  creado en `link-registration.json` para deshacerlo byte a byte), `FindTerminal` y
  `OpenTerminal`, `Lock` y `RunFix`.
- El botón solo lleva `data-fix-link` en reportes de Linux con comando (no macOS,
  Windows ni la solución "vigilar"). En los demás casos solo copia.

## Resolver paso a paso (specs/005)

```text
fix <ID> --steps ─────────────┐
fix → detalle → r → Steps (N) + ID escrito (fixui, PreConfirmed) ─┤
                               ▼
fix_apply.go (única puerta cli → apply) → apply.Session.RunSteps(ctx, fix, representativo, …)
   BuildSteps: acciones tipadas (run) + guía (manual / info) → fusión (solo oculta)
   Steps (N) → ID → por paso: r (+ y) · m (shell del operador) · s · q → finishFix
```

- `internal/apply/steps.go`: `BuildSteps` arma los pasos. Los `run` salen solo de las acciones
  tipadas (argv validado de `packageSteps` o la cuarentena en Go, `Internal`); los pasos de la
  guía son `manual` (con comando) o `info`. La fusión oculta un paso de guía equivalente a la
  acción (gestor + verbo + paquete, actualización del índice, `mv`/`Move-Item`) y la acción
  ocupa su lugar; nunca convierte texto de guía en ejecutable. Sin Apply, los pasos de paquete
  pasan a `manual` con su comando real. `StepsPreview` da la lista que se muestra antes de la
  confirmación escrita (S3), en `--steps` y en la tecla `r`.
- `RunSteps` es un diálogo por líneas fuera de Bubble Tea (la salida del gestor y la shell
  usan la terminal entera). Registra una línea `Attempt` por sesión con `mode: "steps"` y cada
  paso decidido (`kind`, `status`, `description`, `command`, `argv`, `exit_code`); los
  resultados son `completed`, `stopped`, `interrupted`, `cancelled` o `refused`.
  `lastStepsAttempt` muestra el estado de la sesión anterior.
- `internal/apply/shell.go`: `ResolveShell` (`$SHELL` absoluto, existente y listado en
  `/etc/shells`; si no, `/bin/sh`; `%COMSPEC%` en Windows) y `RealShell`, que ejecuta la ruta
  sola, sin argumentos y con la terminal heredada: la herramienta no escribe nada en la shell
  (`TestRealShellCommand`). No escribe archivos.
- `internal/termio`: el único lector de la terminal de `fix`. Lee byte a byte hasta `\n`
  (sin lectura adelantada: lo que el operador escribe para su shell queda en la terminal) y
  tiene a lo sumo una lectura en curso; si una interrupción deja una pendiente, la siguiente
  llamada la recibe (por eso un solo Enter cierra la pausa de `--wait`). No ejecuta comandos ni
  escribe archivos.
- Pruebas: `internal/apply/steps_test.go` (plantillas reales, executor y shell simulados),
  `shell_test.go`, `internal/termio`, `internal/ui/fixui` (`TestResolveStepsKey`),
  `internal/cli/fix_test.go` y `tests/integration/steps_test.go` (Debian 12 con `script(1)`).


## Comandos de solución por origen (specs/007)

```text
inventory (apps.go)            origen por parser: binary · installed · manifest · toolchain
   └─ origin.go / direct.go    dueño (FileOwner → snap/flatpak/Homebrew → código → toolchain → proveedor)
                               entorno de Python (venv, conda, pyenv, framework, base, system, local, broken)
                               directa/transitiva (manifiesto de al lado) · archivo de prueba
appdeps                        target_version = PickVersion(todos los avisos del componente)
   └─ remediation/depcmd.go    pasos + verificación por origen × sistema (comillas sh/PowerShell, sudo)
fixplan                        to_version = target_version · una solución por dueño · sin archivos de prueba
```

- Todo sale de archivos ya en disco (sysfs): no se ejecutan gestores ni intérpretes durante el
  análisis (Principios I y III). `depcmd` es una función pura: recibe el componente resuelto y el
  host y devuelve texto de guía, que la herramienta nunca ejecuta.
- `internal/inventory/origin.go`: `ResolveOwner` y `ResolveEnv`. Un venv, conda o pyenv es del
  usuario dueño aunque esté fuera de `$HOME` (sin `sudo`). Sin intérprete, el entorno es
  `broken` y la guía propone recrearlo, sin inventar una ruta.
- `internal/remediation/depcmd.go`: contrato en
  `specs/007-coherent-fix-commands/contracts/remediation-commands.md`. Nombres y versiones pasan
  `safeargs` (S5); rutas con caracteres de control dejan el paso sin comando.
- `pkg/reportschema/fixplan`: claves `app:os_package:<paquete>` (se une a `pkg:<paquete>` si
  existe), `app:<snap|flatpak|homebrew>:<nombre>`, `app:<vendor|toolchain>:<carpeta>` y
  `dep:<eco>:<dep>:owner:<carpeta>` para código en el equipo. `IsDevVersion` y `ReleaseHint`
  marcan versiones de desarrollo.
- Esquema del reporte 1.3.0: `component.origin`, `direct`, `owner`, `env`, `project_dir`,
  `test_fixture`; `evidence.target_version`, `target_dev`, `target_release_hint`,
  `original_severity`; `fix.to_version_dev`. Todos opcionales.
- Pruebas: tabla del contrato (`depcmd_test.go`), dorados por sistema y "ningún comando de otro
  sistema" (`internal/detectors/appdeps/golden_test.go`), y de punta a punta en contenedores sin
  red (`tests/integration/depfix_test.go`): se siguen los pasos tal cual y el nuevo análisis ya
  no encuentra el hallazgo.

## Consola de análisis local (specs/008)

Dos procesos con privilegios separados (research R1):

```text
navegador ──HTTP 127.0.0.1──▶ server-analytic-console (usuario, red)
                                   │  JSON por líneas (stdin/stdout)
                                   ▼
                              server-analytic console-broker (root vía sudo, SIN red)
                                   │ lee reportes 0600, comprobación en vivo,
                                   ▼ marcas y registro en <data-dir>
```

- **Front** (`cmd/server-analytic-console`, `internal/console`): servidor HTTP solo en loopback,
  página embebida (HTML, CSS y JS propios, sin `innerHTML`, CSP `default-src 'none'`), cliente de
  IA. Nunca corre como root (se niega) y no ejecuta procesos: lanzar el broker, el navegador, el
  explorador y la terminal lo hace `internal/desktop`.
- **Broker** (`internal/broker/serve`, comando oculto `console-broker`): protocolo cerrado de
  `contracts/broker-protocol.md`. Valida cada argumento contra los reportes: IDs que salieron de
  `reports.list`, huellas que existen, `host_id` del equipo para toda acción local, rutas y
  comandos tomados del reporte (`local.check`). No tiene operaciones de ejecución.
- **Seguridad HTTP**: el navegador se abre sin token; la página pide un código de emparejamiento
  que solo aparece en la terminal (o la URL `/auth?t=…`, también solo en la terminal); ambos
  valen una vez y cinco códigos incorrectos cierran la consola. Después: cookie `HttpOnly` +
  `SameSite=Strict`, control de `Host` (421) y `Origin` (403), `X-SA-CSRF` en cada POST, sin CORS.
- **Ciclo de vida**: Ctrl+C, 30 min sin actividad (los latidos no cuentan) o 3 min sin latidos
  cierran la consola; el broker ignora SIGINT y termina al leer EOF, así la consola registra su
  cierre y no quedan procesos.
- **Comprobación en vivo** (`internal/inspect`): archivo y hash, dueño e integridad
  (`internal/provenance`), firma (WinVerifyTrust en Windows, `codesign` en macOS), procesos con
  su cadena de padres, conexiones, persistencia (`persistence.Items`), diferencias con el reporte
  y lo que no se pudo ver. Las señales y la sugerencia salen de la tabla fija de research R8.
- **Marcas** (`internal/marks`): `<data-dir>/marks/marks.json`, clave `host_id` + huella +
  `sha256`. `scan` las aplica antes del plan (Info, `evidence.operator_mark`, fuera de
  `fixplan`); si el hash cambió, `operator_mark_expired` y la severidad original. Esquema 1.4.0.
- **IA** (`internal/console/ai`): YAML estricto, clasificación local/privada/remota de todas las
  IP resueltas con la IP fijada en el dialer, sin proxy ni redirecciones, doble enmascarado
  (`internal/redact`), datos delimitados por un marcador de sesión. Las respuestas solo se
  muestran: ningún endpoint toma texto de la IA como comando, ruta, ID o motivo.
- **Registro**: `<data-dir>/console/actions.ndjson` (0600, append-only) con `console_start`,
  `console_stop`, `mark`, `unmark`, `inspect`, `open_folder`, `open_terminal`, `start_steps` y
  `ai_query` (solo proveedor, modelo, si es remoto y bytes).
- **Políticas**: `no-console` y `no-console-ai` en `/etc/server-analytic/`,
  `%ProgramData%\server-analytic\` o junto al binario.
- **Windows**: no hay `sudo`; el broker corre con el mismo token que la consola (ver Complexity
  Tracking del plan). macOS y Windows quedan para validación manual (quickstart §7).
