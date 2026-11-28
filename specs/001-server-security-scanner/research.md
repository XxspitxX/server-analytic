# Research: Analizador Local de Seguridad para Servidores

**Feature**: `001-server-security-scanner` | **Fecha**: 2026-11-19 | **Plan**: [plan.md](./plan.md)

Este documento resuelve las incógnitas del Technical Context. Cada decisión sigue el formato
Decisión, Razón y Alternativas.

---

## R1. Toolchain de Go y plataformas legacy

**Decisión**: Hay dos *flavors* de build.

| Flavor | Toolchain | Plataformas | Alcance |
|--------|-----------|-------------|---------|
| **main** | Go 1.27.x (estable vigente, agosto 2026) | Linux kernel ≥ 3.2 (amd64, arm64, 386, armv6/v7), Windows 10 / Server 2016 o superior (amd64, arm64, 386), macOS 13 o superior (amd64, arm64) | Completo (todos los FR) |
| **legacy** | Go 1.20.14 (último que soporta los sistemas de abajo) | Linux kernel 2.6.32–3.1 (RHEL/CentOS 6 y similares), Windows 7 / Server 2008 R2, 2012 y 2012 R2 (amd64, 386), macOS 10.13–12 (amd64) | Reducido; ver abajo |

El flavor legacy es un **módulo Go separado** (`legacy/`). Comparte con el flavor main solo el
paquete de tipos del reporte (`pkg/reportschema`, que se mantiene compatible con Go 1.20). Así,
su reporte JSON es 100 % consolidable con el resto de la flota. Cubre estas áreas:

- inventario de paquetes por medio de comandos de solo lectura (`rpm -qa --qf`, `dpkg-query -W`,
  registro de Windows) cruzado con la misma base de vulnerabilidades;
- puertos y procesos;
- cuentas;
- persistencia;
- permisos SUID y world-writable;
- el hallazgo **Crítico** de sistema fuera de soporte.

No incluye la TUI en vivo (usa salida de texto línea a línea), ni dependencias de aplicaciones,
ni escaneo de malware, ni el modo guiado.

Al arrancar, el binario main detecta si el sistema está por debajo de sus mínimos. Si es así,
indica al operador que use el binario legacy. El menú `make` genera ambos flavors.

**Razón**:

- Go 1.21 y posteriores requieren Windows 10 / Server 2016.
- Go 1.24 y posteriores requieren kernel Linux ≥ 3.2.
- Go 1.27 requiere macOS 13 Ventura
  ([Go Wiki: Minimum Requirements](https://go.dev/wiki/MinimumRequirements),
  [Go 1.27 Release Notes](https://go.dev/doc/go1.27)).

La aclaración Q4 de la spec exige soportar sistemas viejos. Un solo toolchain no puede cubrir
ambos extremos sin congelar todo el proyecto en Go 1.20, que no tiene parches, ni ninguna de las
librerías modernas (SCALIBR, gopsutil v4 y Bubble Tea requieren Go ≥ 1.22–1.24).

**Riesgo aceptado**: Go 1.20 ya no recibe parches de seguridad. Se mitiga porque el binario
legacy no tiene código de red, es de solo lectura, procesa solo datos locales y la base firmada,
y su alcance de código es pequeño y auditado. Queda cubierto por la "Excepción del flavor legacy" de la constitución (v1.1.0, ampliada en v1.2.0: revisión obligatoria de govulncheck, bloqueo por hallazgos alcanzables salvo aceptación "alcanzable, no explotable" firmada y revalidada, y advertencia visible).

**Alternativas consideradas**:

- *Solo Go 1.27*: deja fuera Server 2008 R2/2012 y CentOS 6, lo que contradice la Q4. Se descarta.
- *Todo en Go 1.20*: sin parches, sin generics modernos ni librerías actuales, y obliga a
  reimplementar todos los extractores. Se descarta.
- *Go 1.23 para el legacy de Linux y 1.20 para el de Windows*: añade un tercer toolchain sin
  beneficio funcional. Se descarta.
- *Windows Server 2008 (no R2) / Vista*: ningún toolchain Go razonable lo soporta. **Queda sin
  soporte**, y la documentación dice que se analice desde el disco montado en otro equipo (fuera
  de alcance).

---

## R2. Inventario de software (paquetes del SO y dependencias de aplicaciones)

**Decisión**: Usar **OSV-SCALIBR** (`github.com/google/osv-scalibr`) como librería embebida, con
sus extractores de filesystem:

- **SO**: dpkg, rpm (incluye BerkeleyDB, NDB y SQLite, en Go puro), apk, pacman, portage, nix,
  snap, flatpak, homebrew, módulos de kernel y vmlinuz.
- **Lenguajes**: Go binaries/buildinfo, npm/yarn/pnpm, Python (wheels, requirements, poetry,
  pipenv), Java (jar/pom/gradle), Ruby (Gemfile.lock), PHP (composer.lock), .NET (deps.json,
  packages.lock), Rust (Cargo.lock).
- **Windows**: el extractor `windows/winproducts` y la lectura del registro *Uninstall* (propia,
  con `golang.org/x/sys/windows/registry`) para el software instalado, y los KB/hotfix y el
  build+UBR del SO para el nivel de parches.
- **macOS**: homebrew (SCALIBR), apps en `/Applications` (lectura de `Info.plist` con
  `howett.net/plist`) y la versión del SO.

SCALIBR también genera el SBOM en CycloneDX y SPDX (FR-009).

**Razón**: SCALIBR es la librería de Google que alimenta osv-scanner. Es Go puro, extensible por
plugins y cubre la mayoría de los gestores de paquetes y ecosistemas de una vez
([osv-scalibr](https://github.com/google/osv-scalibr),
[lista de extractores](https://pkg.go.dev/github.com/google/osv-scalibr/extractor/filesystem/list)).
Linux es su plataforma principal, y el soporte de Windows y Mac es experimental. Por eso
complementamos esas dos plataformas con extractores propios detrás de la misma interfaz.

**Alternativas consideradas**:

- *Syft (Anchore) como librería*: muy completo, pero arrastra muchas dependencias (incluye
  extractores de imágenes de contenedor) y su API como librería cambia a menudo. Se descarta como
  principal.
- *Trivy como librería*: no está pensado para usarse embebido y su base de vulnerabilidades tiene
  su propio formato y licencia. Se descarta.
- *Parsers propios para todo*: reinventa años de trabajo y viola el Principio V. Se descarta.

---

## R3. Base de datos de vulnerabilidades offline

**Decisión**: Usar un **paquete propio firmado** (`.sadb`) generado por un segundo binario,
`server-analytic-db`, que se ejecuta en una estación autorizada con internet.

- **Contenido**:
  - **OSV** (export completo por ecosistema desde el bucket público `osv-vulnerabilities`):
    Debian, Ubuntu, Alpine, Red Hat, Rocky, AlmaLinux, SUSE/openSUSE, Mageia, Wolfi, Go, npm,
    PyPI, Maven, RubyGems, Packagist, NuGet, crates.io.
  - **Fuentes no cubiertas por OSV**:
    - Amazon Linux: `updateinfo.xml` de ALAS;
    - Oracle Linux: OVAL de ELSA;
    - Arch Linux: JSON de security.archlinux.org;
    - Windows: API CVRF de MSRC, que relaciona cada producto y build con su KB y sus CVE.
  - **Enriquecimiento**: CISA **KEV** (explotación conocida), **EPSS** de FIRST (probabilidad de
    explotación) y **endoflife.date** (fechas de fin de soporte por SO, distribución y runtime).
  - **Firmas de malware** (ver R6).
- **Formato**: archivo `tar` con:
  - `manifest.json`: versión, fecha, fuentes con su hash, tamaño y esquema;
  - `vulns.bbolt`: índice clave-valor por `ecosistema/paquete`, solo con los campos necesarios
    (id, alias, rangos afectados, versión corregida, severidad, CVSS, referencias);
  - `eol.json`, `kev.json`, `epss.bin`, `malware/`.

  Todo comprimido con zstd y acompañado de `manifest.json.minisig`.
- **Motor**: `go.etcd.io/bbolt` (Go puro; funciona en 386 y arm). Se abre en modo solo lectura
  con `mmap`. En plataformas de 32 bits, el tamaño descomprimido se mantiene por debajo de 1 GB
  para no agotar el espacio de direcciones.
- **Comparación de versiones**: el paquete `semantic` de osv-scalibr, que implementa la
  comparación nativa de cada ecosistema (dpkg, rpm, apk, semver, PEP 440, Maven).
- **Firma**: ed25519 en formato **minisign** (`github.com/jedisct1/go-minisign`, Go puro). La
  llave pública de confianza va compilada en el binario. Un paquete con firma inválida, hash de
  contenido distinto o versión de esquema incompatible se rechaza, y la base anterior se mantiene
  (FR-030).
- **Antigüedad**: el reporte siempre muestra `manifest.generated_at`. Si tiene más de 7 días,
  aparece un aviso (FR-031).
- **Distribución**: la base **no** va embebida en el binario. Viaja como un archivo junto al
  ejecutable, porque son unos 40–80 MB comprimidos y embeberla multiplicaría el tamaño de los más
  de 12 binarios. La carpeta de distribución que genera `make dist` contiene el binario, la base
  vigente y los checksums.

**Razón**: el Principio I prohíbe que el escáner use la red. Al separar la descarga en otro binario
que nunca se despliega en los servidores, el escáner **no contiene ningún cliente HTTP**, y eso se
puede verificar en CI (R10). Las fuentes elegidas son las que usan osv-scanner, Grype y Trivy.

**Alternativas consideradas**:

- *Flag `--online-update` en el mismo escáner*: la constitución lo permite, pero obliga a incluir
  `net/http` y TLS en el binario de los servidores. La separación da una garantía comprobable más
  fuerte. Se descarta.
- *SQLite (`modernc.org/sqlite`)*: Go puro, pero es mucho más pesado (unos 10 MB extra en el
  binario) y más lento de compilar para 6 arquitecturas. bbolt basta para búsquedas por clave.
  Se descarta.
- *Reutilizar la base de Grype o de Trivy*: tienen licencias y formatos ajenos, y su ciclo de
  vida está atado a sus proyectos. Se descarta.

---

## R4. Puertos, procesos, persistencia y cuentas

**Decisión**:

- **Procesos y sockets**: `github.com/shirou/gopsutil/v4` (CGO-free; soporta linux 386/arm,
  windows y darwin) para la lista de procesos, su ejecutable, cmdline, usuario y hash, y para las
  conexiones en estado LISTEN con el PID dueño. En Linux se complementa con la lectura directa de
  `/proc/net/{tcp,tcp6,udp,udp6}` y `/proc/<pid>/exe`, que detecta binarios borrados
  (`(deleted)`). En macOS, gopsutil invoca `lsof`, que es de solo lectura y está en la allowlist
  (R9).
- **Exposición**: un socket que escucha en `0.0.0.0`, `::` o en una IP no loopback se considera
  "expuesto". Si además el firewall local (R5) permite el puerto, la exposición se clasifica como
  "expuesto confirmado".

  **No** se hacen escaneos activos ni conexiones TCP, ni siquiera a localhost. Enumerar los
  sockets es más preciso y garantiza que no se genere tráfico (SC-003).
- **Procesos sospechosos** (FR-011): se aplican estas reglas:
  1. el binario no pertenece a ningún paquete (se cruza con el inventario de R2);
  2. el binario está en `/tmp`, `/dev/shm`, `/var/tmp`, `%TEMP%` o `AppData\Local\Temp`;
  3. el binario fue borrado del disco;
  4. el nombre imita procesos del sistema (distancia de edición ≤ 2 respecto de una lista como
     `sshd`, `svchost.exe` o `lsass.exe`, pero con otra ruta);
  5. el hash coincide con IOCs de la base (R6);
  6. hay un proceso sin TTY con conexiones salientes a puertos inusuales.

  La lista de conexiones se lee localmente; no se generan conexiones.
- **Persistencia**:
  - Linux: unidades y timers de systemd, crontab de sistema y de usuarios, `/etc/rc.local`,
    init.d, `ld.so.preload`, módulos de kernel cargados contra los del paquete, perfiles de
    shell globales y archivos `authorized_keys` con `command=`.
  - Windows: servicios, tareas programadas (se lee `C:\Windows\System32\Tasks` como XML), Run y
    RunOnce, Winlogon, WMI subscriptions (por medio de un comando de la allowlist) y la carpeta
    Startup.
  - macOS: LaunchAgents, LaunchDaemons y login items.
- **Cuentas**:
  - Linux: `/etc/passwd` y `/etc/shadow` (UID 0, contraseñas vacías o bloqueadas, cuentas de
    servicio con shell), `/etc/sudoers` y `sudoers.d` (`NOPASSWD`, `ALL`), y `authorized_keys`
    (tipo y tamaño de llave, opciones).
  - Windows: miembros de Administrators (API NetLocalGroupGetMembers por medio de
    `golang.org/x/sys/windows`), cuentas habilitadas sin contraseña requerida, y si la cuenta
    Guest está activa.
  - macOS: el grupo `admin` por medio de `dscl` (allowlist).

**Razón**: gopsutil es el estándar de facto en Go para esta información en todas las plataformas
y no necesita cgo. Las fuentes de persistencia siguen MITRE ATT&CK (TA0003).

**Alternativas**: *osquery* como dependencia externa. Es potente, pero requiere instalarlo, lo
que viola el Principio II. Queda solo como inspiración del modelo de datos.

---

## R5. Hardening y configuración (estilo CIS)

**Decisión**: Usar un **motor de reglas declarativas** propio. Las reglas se escriben en YAML,
se embeben con `go:embed` y se organizan por paquetes (`linux-common`, `debian`, `rhel`, `suse`,
`alpine`, `windows`, `macos`).

- **Tipos de verificación**:
  - `file_regex` (contenido de configuración, por ejemplo `PermitRootLogin` en sshd_config);
  - `file_perm` (modo, dueño);
  - `sysctl` (se lee `/proc/sys`);
  - `service_state` (se lee la unidad o el registro de servicios);
  - `registry_value` (Windows);
  - `plist_value` (macOS);
  - `command_output` (solo comandos de la allowlist, R9);
  - `package_absent` (por ejemplo telnet-server).
- **Contenido de cada regla**: id propio (`SA-HARD-<os>-NNN`), control CIS de referencia (solo
  el número del control), severidad, explicación en español, remediación por distribución y
  verificación.
- **Cobertura inicial (nivel 1)**:
  - SSH: root login, autenticación por contraseña, protocolos y cifrados débiles.
  - Firewall activo: nftables, iptables, firewalld o ufw; Windows Firewall con sus 3 perfiles;
    `pf` o el application firewall en macOS.
  - Auditoría: auditd, Windows audit policy.
  - sysctl de red: `ip_forward`, `rp_filter`, `accept_redirects`, ASLR.
  - Montajes de `/tmp` con noexec.
  - Servicios innecesarios: telnet, rsh, ftp, xinetd.
  - Política de contraseñas.
  - Windows: SMBv1, RDP con NLA, LLMNR, UAC, Defender activo y cifrado BitLocker.
  - macOS: SIP, Gatekeeper, FileVault y actualizaciones automáticas.

**Razón**: el texto de los CIS Benchmarks tiene copyright. Por eso las reglas se escriben de
cero, en lenguaje propio, y referencian solo el identificador del control. Un formato declarativo
permite que el equipo de seguridad añada reglas sin tocar el código Go, y permite probarlas con
fixtures.

**Alternativas**:

- *OpenSCAP*: requiere instalación y XCCDF/OVAL, es pesado y solo cubre Linux. Se descarta.
- *Lynis*: es un script de shell externo; viola los Principios II y V (la herramienta debe
  funcionar sin dependencias externas). Se descarta.
- *Reglas escritas en código Go*: son difíciles de revisar para quien no programa. Se descarta.

---

## R6. Escaneo de malware sin cgo

**Decisión**: Usar tres capas, todas en Go puro.

1. **IOCs de hash**: SHA-256 de MalwareBazaar (abuse.ch, licencia CC0), las muestras de los
   últimos 24 meses filtradas por tipo ELF, PE, Mach-O, script y webshell, más la cadena de prueba
   **EICAR**. Se buscan en un set en memoria.
2. **Reglas YARA**: usar **Yargo** (Sansec, Go puro, 2026), que implementa el subconjunto de YARA
   orientado a texto (PHP, JS, shell) y es entre 6 y 7 veces más rápido en texto
   ([Sansec Yargo](https://sansec.io/research/yargo)). Las reglas vienen de **YARA-Forge** (paquete
   *core*) y de **signature-base** (Neo23x0, licencia DRL 1.1, con atribución). El builder
   (`server-analytic-db`) compila y filtra las reglas, y **descarta** las que usan módulos o
   construcciones que Yargo no soporta. Al final reporta cuántas reglas quedaron. El builder puede
   validarlas contra YARA real, porque corre en la estación.
3. **Heurísticas propias**:
   - ejecutables ELF o PE con entropía > 7.2 en rutas temporales (indicio de empaquetado);
   - webshells en raíces web (`eval(base64_decode(`, `assert($_POST`, `system($_GET`);
   - scripts con *reverse shell* (`bash -i >& /dev/tcp/`).

- **Alcance por defecto** (FR-011a): rutas temporales, `/home/*` y `C:\Users\*` (sin entrar en
  archivos de más de 50 MB), raíces web detectadas (`/var/www`, `/srv`, `C:\inetpub`, y rutas
  sacadas de la configuración de nginx o Apache), y los ejecutables referenciados por procesos y
  por persistencia. Con `--full-disk` se escanea todo el sistema de archivos local, sin montajes
  de red ni pseudo-filesystems; antes de empezar se estima el tiempo con un conteo rápido y se
  pide confirmación (o `--yes`).
- **Rendimiento**: los archivos se leen con un buffer y un límite de bytes por archivo (los
  primeros y los últimos 4 MB para firmas de texto, y el archivo entero para el hash). Se usa un
  pool de workers acotado y prioridad de IO baja.

**Riesgo**: Yargo es reciente y su compatibilidad es parcial. **Spike obligatorio** al inicio de
la implementación: validar su licencia, su API como librería y la tasa de reglas de YARA-Forge
core que soporta. **Plan B**: `github.com/kgwinnup/go-yara`, otro YARA en Go puro con
compatibilidad parcial. **Plan C**: un motor propio de *string-sets* con Aho-Corasick
(`github.com/petar-dambovaliev/aho-corasick`) a partir de las reglas que solo usan `strings` con
condiciones `any/all/N of them`, que traduce el builder.

**Alternativas**:

- *`hillu/go-yara` o YARA-X*: requieren cgo y libyara, lo que impide binarios estáticos
  (Principio II). Se descartan.
- *Firmas de ClamAV*: la licencia de redistribución de las firmas es ambigua y su formato es
  complejo. Se descartan.

---

## R7. Salida en vivo, TUI y modo guiado

**Decisión**:

- **Arquitectura de eventos**: cada detector publica `Event`s (`domain_started`, `finding`,
  `domain_finished`, `warning`) en un canal. Un *fan-out* los envía a tres consumidores:
  1. el **writer NDJSON**, que agrega cada evento a `findings.ndjson` con `fsync` tras cada
     hallazgo y así cumple FR-018c;
  2. el **renderer de UI**;
  3. el **agregador** que arma el reporte final.

  Un *heartbeat* cada segundo actualiza el progreso (SC-002a: nunca más de 5 s sin actualizar).
- **Terminal interactiva** (se detecta con `golang.org/x/term.IsTerminal`): se usa **Bubble Tea**
  con Lip Gloss (charmbracelet). Arriba van las líneas de hallazgo, con color por severidad, y
  abajo un panel fijo con el estado de cada área (✓, ⟳, ·), los contadores por severidad y el
  tiempo transcurrido. El filtro `--live-min-severity` (por defecto `medium`) decide qué se lista.
  Los niveles inferiores solo suman en los contadores (FR-018a).
- **Sin TTY** (cron, redirección o `--plain`): una línea por evento en texto simple, por ejemplo
  `[ALTA] puertos  Servicio expuesto: redis 0.0.0.0:6379 (pid 812)`. Con `--live-format=ndjson`
  se emite NDJSON por stdout (FR-018d).
- **Modo guiado** (`server-analytic guide`): un programa Bubble Tea que recorre el plan de acción
  un hallazgo a la vez. Muestra el riesgo, los pasos numerados con comandos copiables y la
  verificación, y permite marcar hallazgos como "revisado" en un archivo de estado propio. Nunca
  ejecuta comandos (Principio III).
- **Windows**: Bubble Tea soporta la consola moderna de Windows 10 o superior. El flavor legacy
  solo usa salida simple.

**Alternativas**:

- *Renderer ANSI propio*: menos dependencias, pero el modo guiado necesita manejo de teclado,
  scroll y redimensionado, que Bubble Tea ya resuelve. Se descarta.
- *tview*: es más pesado y más orientado a widgets. Se descarta.

---

## R8. Prioridad, identidad estable y comparación entre análisis

**Decisión**:

- **Puntuación de prioridad** (FR-020), de 0 a 100:
  - base por severidad: Crítica 40, Alta 30, Media 20, Baja 10, Info 0;
  - +20 si está en KEV;
  - +EPSS × 15;
  - +15 si el componente o servicio está expuesto a la red;
  - +10 si hay un proceso activo que usa el componente;
  - +10 si se trata de malware o de un proceso sospechoso confirmado.

  Se recorta a 100. Las bandas son **P1** (≥ 70), **P2** (50–69), **P3** (25–49) y **P4** (< 25).
  El plan de acción ordena por banda, luego por puntuación y luego por categoría.
- **Fingerprint de hallazgo**: `sha256(rule_id | host_id | clave_de_evidencia)`. La clave de
  evidencia depende del tipo de hallazgo, por ejemplo `paquete+vuln_id`, `proto+puerto+binario`,
  `ruta` o `control`. **No** incluye la versión instalada, de modo que un paquete actualizado pero
  todavía vulnerable sigue siendo el mismo hallazgo (FR-022).
- **Host ID**: `sha256("server-analytic:" + id_de_máquina)`, donde el id de máquina es:
  - en Linux, `/etc/machine-id` o `/var/lib/dbus/machine-id`;
  - en Windows, `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`;
  - en macOS, `IOPlatformUUID` por medio de `ioreg` (allowlist).

  Si no hay id de máquina, se usa hostname + MAC de la primera interfaz física. El valor crudo
  nunca sale en el reporte.
- **Diff** (`server-analytic diff` y, automáticamente, al terminar un análisis si hay uno previo):
  compara conjuntos de fingerprints y clasifica cada hallazgo como `new`, `pending` o `resolved`.
  Los análisis previos se guardan en `<data-dir>/history/<timestamp>/report.json`, con rotación
  que conserva los últimos 10.

---

## R9. Solo lectura, recursos y comandos externos

**Decisión**:

- **Escritura**: todas las operaciones de escritura pasan por un único paquete
  (`internal/outfs`). Ese paquete solo acepta rutas dentro de `--output-dir` (por defecto
  `./server-analytic-out/`) o del data-dir (base de vulnerabilidades e historial). Los archivos se
  crean con modo `0600` y los directorios con `0700`; en Windows se aplica una ACL que solo
  permite al usuario actual y a SYSTEM (FR-025). Un linter propio (un analizador de `go vet`) falla
  la compilación si aparece `os.Create`, `os.WriteFile`, `os.OpenFile` con flags de escritura,
  `os.Remove` u `os.Rename` fuera de `internal/outfs`.
- **Comandos externos**: solo se ejecutan a través de `internal/sysexec`, que tiene una
  **allowlist** fija de binarios con rutas absolutas y argumentos de solo lectura:
  - `rpm -qa`, `dpkg-query -W`;
  - `systemctl list-unit-files`, `lsof -nP -iTCP -sTCP:LISTEN`;
  - `ioreg -rd1 -c IOPlatformExpertDevice`, `dscl . -read /Groups/admin`;
  - `auditpol /get`, `netsh advfirewall show allprofiles`.

  Cada comando tiene un timeout, un entorno mínimo (`LANG=C`) y nunca recibe argumentos que
  vengan del contenido analizado.
- **Recursos** (FR-007):
  - Linux: `setpriority(PRIO_PROCESS, 0, 19)` e `ioprio_set(IOPRIO_CLASS_IDLE)` por medio de
    `golang.org/x/sys/unix`.
  - Windows: `SetPriorityClass(PROCESS_MODE_BACKGROUND_BEGIN)`.
  - macOS: `setpriority` y `setiopolicy_np` a través de syscall, con `nice` como alternativa.
  - `GOMAXPROCS` se limita a 1 por defecto (`--cpus N` lo cambia).
  - Cada detector corre con un `context.WithTimeout` (por defecto 3 min; malware 6 min; con
    `--full-disk` no hay límite). Si se agota el tiempo, el área se marca como `partial`.
- **Concurrencia**: un `errgroup` con un semáforo de 2 detectores simultáneos. Un fallo en un
  detector se registra como un evento `warning` y no aborta el análisis.
- **Lock**: `<output-dir>/.lock`, con PID y hostname. Si existe y su PID sigue vivo, el análisis
  termina con código 12 (edge case de dos ejecuciones simultáneas).

---

## R10. Seguridad de la cadena de suministro y verificación de "cero red"

**Decisión**:

- **Garantía de cero red, comprobable**: un test (`make verify-nonet`) ejecuta
  `go list -deps ./cmd/server-analytic` y falla si aparecen `net/http`, `crypto/tls`,
  `net/smtp` o `net/rpc`. El paquete `net` está permitido, porque gopsutil lo usa solo para
  parsear direcciones IP. Además, una prueba de integración en Linux corre el análisis completo
  dentro de `unshare --net` y con `strace -f -e trace=connect,bind,listen`, y verifica que haya
  cero llamadas `connect`, `bind` y `listen` hacia sockets de red (SC-003).
- **Calidad**: `go vet`, `staticcheck`, `golangci-lint` (con gosec habilitado) y `govulncheck`
  en `make lint` y `make vuln-check`.
- **Release**: GoReleaser (OSS), con estas opciones:
  - flags `-trimpath -buildvcs=true` y `-ldflags "-s -w -buildid= -X version=…"`;
  - `CGO_ENABLED=0` y `SOURCE_DATE_EPOCH` tomado del commit, para builds reproducibles;
  - checksums SHA-256, firma minisign de los checksums y SBOM CycloneDX de la herramienta
    (generado con SCALIBR o con `cyclonedx-gomod`).
- **Redacción de secretos** (FR-025): los hallazgos de secretos guardan la ruta, el tipo de
  secreto, la línea, los 4 primeros caracteres y la longitud. Nunca guardan el valor. Un test
  verifica que ningún fixture de secreto aparezca literal en el reporte.
- **Telemetría**: ninguna.

---

## R11. Reportes, esquema y consolidación de flota

**Decisión**:

- `report.json`: JSON Schema 2020-12 versionado (`schema_version: "1.0.0"`), definido en
  [contracts/report.schema.json](./contracts/report.schema.json). Se serializa con
  `encoding/json/v2`, que es estándar desde Go 1.27. El flavor legacy usa `encoding/json` v1 con
  los mismos tipos de `pkg/reportschema`.
- `findings.ndjson`: el stream de eventos en vivo, definido en
  [contracts/live-events.schema.json](./contracts/live-events.schema.json).
- `report.html`: un único archivo autocontenido (CSS y JS inline, sin CDN) generado con
  `html/template`. Incluye un resumen, el plan de acción con filtros por severidad y área, el
  detalle con la remediación y el diff contra el análisis anterior.
- `report.md`: la versión Markdown, para pegar en tickets.
- `sbom.cdx.json`: el SBOM en CycloneDX 1.6.
- **Consolidación** (`server-analytic fleet <carpeta>`):
  - recorre los `report.json`, los valida contra el esquema (acepta toda la serie MAJOR 1.x) y
    reporta los inválidos sin abortar (FR-028);
  - agrupa por `host_id`, y si un host tiene varias rondas las ordena por fecha;
  - genera `fleet.json` y `fleet.html` con: un ranking de hosts por puntuación de riesgo (la suma
    de las prioridades de sus hallazgos abiertos, con peso extra para P1); las vulnerabilidades
    ordenadas por número de hosts afectados; el avance entre rondas (resueltos, pendientes y
    nuevos por host); y la distribución por SO.
  - El objetivo es 200 reportes en menos de 2 minutos (SC-008). La lectura y la validación se
    paralelizan y la agregación se hace en memoria; con 200 reportes de unos 2 MB son unos 400 MB
    en el peor caso, que se procesan en streaming por host.
- **Códigos de salida** (FR-026):

  | Código | Significado |
  |--------|-------------|
  | 0 | Sin hallazgos o solo Info |
  | 1 | Máximo Baja |
  | 2 | Máximo Media |
  | 3 | Máximo Alta |
  | 4 | Máximo Crítica |
  | 10 | Error de uso |
  | 11 | Error de ejecución |
  | 12 | Otro análisis en curso |
  | 13 | Base de vulnerabilidades inválida o ausente (el análisis igual corre, salvo con `--require-db`) |

---

## R12. Remediación por SO y distribución

**Decisión**: Las plantillas de remediación son YAML embebido, indexadas por `rule_id`. Cada una
tiene variantes por `os_family` y `distro_family`:

- `debian`: `apt-get install --only-upgrade <pkg>`
- `rhel`: `dnf upgrade <pkg>`, o `yum` si la versión es ≤ 7
- `suse`: `zypper update <pkg>`
- `alpine`: `apk upgrade <pkg>`
- `arch`: `pacman -Syu`
- `amazon`: `yum update --security`, o `dnf` en AL2023
- `windows`: KB y `wusa` o Windows Update
- `macos`: `softwareupdate -i`, o `brew upgrade <pkg>`

Cada variante tiene una verificación, por ejemplo `dpkg-query -W -f='${Version}' <pkg>` comparado
con la versión corregida. Para las dependencias de aplicaciones, la remediación genera el comando
del ecosistema (`npm install <pkg>@<fixed>`, `pip install '<pkg>>=<fixed>'`, `go get
<mod>@<fixed>`) e indica la ruta del lockfile.

Si no hay una variante específica, se usa una plantilla genérica y el reporte marca el hallazgo
como `remediation_generic: true`. SC-005 se valida con un test que recorre todas las reglas de
severidad Media o superior y exige una variante para cada familia soportada.

Los textos están en español. Los mensajes de la interfaz van en un catálogo propio
(`internal/i18n`, archivos `es.yaml` embebidos), con claves estables para poder agregar idiomas.

---

## R13. Menú `make`

**Decisión**: El `Makefile` está escrito en GNU Make con POSIX sh. El objetivo por defecto, `menu`,
muestra un menú numerado (con `read`) que llama a los objetivos individuales. `make help`
genera una lista automática a partir de comentarios `## descripción` en cada objetivo. En
Windows se usa desde Git Bash o WSL; la documentación lo indica. Ver
[contracts/makefile.md](./contracts/makefile.md).

**Alternativas**:

- *Taskfile o mage*: añade una herramienta más, y el usuario pidió `make` explícitamente. Se
  descarta.
- *Menú dentro del binario*: el binario ya tiene su modo guiado, pero las tareas de construcción
  y validación necesitan el código fuente, y eso le corresponde a `make`. Se descarta.

---

## Resumen de dependencias

| Dependencia | Uso | CGO | 386/arm |
|-------------|-----|-----|---------|
| `github.com/google/osv-scalibr` | Inventario, SBOM, comparación de versiones | No | Sí |
| `github.com/shirou/gopsutil/v4` | Procesos, sockets, host | No | Sí |
| `golang.org/x/sys`, `golang.org/x/term` | Syscalls, registro de Windows, detección de TTY | No | Sí |
| `go.etcd.io/bbolt` | Índice de la base de vulnerabilidades | No | Sí (< 1 GB) |
| `github.com/klauspost/compress/zstd` | Compresión del paquete de la base | No | Sí |
| `github.com/jedisct1/go-minisign` | Verificación de firmas | No | Sí |
| Yargo (Sansec) *(pendiente del spike)* | Reglas YARA | No | Sí |
| `github.com/spf13/cobra` | CLI | No | Sí |
| `github.com/charmbracelet/bubbletea`, `lipgloss` | TUI en vivo y modo guiado | No | Sí |
| `go.yaml.in/yaml/v3` | Reglas, remediación, i18n | No | Sí |
| `howett.net/plist` | macOS plist | No | Sí |
| *(solo tests)* `github.com/santhosh-tekuri/jsonschema/v6` | Validación del esquema | — | — |

## Fuentes

- [Go Wiki: Minimum Requirements](https://go.dev/wiki/MinimumRequirements)
- [Go 1.27 Release Notes](https://go.dev/doc/go1.27)
- [OSV-SCALIBR](https://github.com/google/osv-scalibr) ·
  [Lista de extractores](https://pkg.go.dev/github.com/google/osv-scalibr/extractor/filesystem/list)
- [Sansec Yargo (YARA en Go puro)](https://sansec.io/research/yargo) ·
  [kgwinnup/go-yara](https://beta.pkg.go.dev/github.com/kgwinnup/go-yara) ·
  [hillu/go-yara (cgo)](https://pkg.go.dev/github.com/hillu/go-yara/v4)

---

## Revisiones durante la implementación

### R2 (revisado el 2026-11-19): inventario con parsers propios en lugar de los extractores de SCALIBR

**Hallazgo**: todos los extractores de OSV-SCALIBR v0.5.3 importan, de forma transitiva,
`net/http` y `crypto/tls`. Llegan por `plugin/config` (que todos los extractores usan), gRPC,
`go-containerregistry` y oauth2. Eso hace fallar `make verify-nonet`, la garantía comprobable
del Principio I definida en R10.

**Decisión**:
- De SCALIBR solo se usa el paquete `semantic` (comparación de versiones por ecosistema), que
  no tiene dependencias de red.
- El inventario se implementa en `internal/inventory` con parsers propios en Go puro:
  - SO: dpkg (`status` y `info/*.list`), apk (`installed`), pacman (`local/*/desc` y `files`) y
    rpm mediante `github.com/erikvarga/go-rpmdb` (sqlite, ndb y bdb, sin red; es la misma
    librería que usa SCALIBR).
  - Aplicaciones: package-lock.json, yarn.lock, pnpm-lock.yaml, requirements*.txt, poetry.lock,
    Pipfile.lock, `*.dist-info/METADATA`, Cargo.lock, Gemfile.lock, composer.lock,
    packages.lock.json, `*.deps.json`, pom.xml (solo versiones literales), jar/war/ear
    (`META-INF/maven/**/pom.properties`) y binarios Go (`debug/buildinfo`, incluido `stdlib`).

**Costo**: mantenimiento propio de unos 600 líneas de parsers. Se acepta, porque mantener la
garantía verificable de "cero red" es no negociable.

**Dependencias agregadas en implementación** (Principio VII):

| Dependencia | Motivo |
|-------------|--------|
| `github.com/erikvarga/go-rpmdb` | Lectura de la base rpm en Go puro (sin red) |
| `golang.org/x/sync` | errgroup y semáforos |
| `golang.org/x/tools` | Analizador `outfscheck` (solo herramienta de lint, no entra en el binario) |
| `github.com/santhosh-tekuri/jsonschema/v6` | Validación de reportes en tiempo de ejecución (`fleet`, `report`), no solo en tests |
| `github.com/wasilibs/go-re2`, `github.com/tetratelabs/wazero` | Las arrastra Yargo para las regex YARA (Go puro). Ver spike-yara.md |
