# Research: Barra de progreso y plan de soluciones

No quedan NEEDS CLARIFICATION. Las decisiones se apoyan en el código existente:

- `internal/findings/plan.go`: agrupa solo vulnerabilidades por componente.
- `internal/remediation`: plantillas YAML que producen texto de shell.
- `internal/engine/events`: `DomainProgress` con items done/total.
- `internal/ui/guide`: TUI Bubble Tea por hallazgo.
- `report.json`: `domains[].duration_ms`.

## R1. Porcentaje y estimación: ponderar por áreas con lo aprendido del análisis anterior

- **Decision**: el progreso global es la suma ponderada del avance de cada área habilitada.
  - **Avance de un área**:
    - 1 si terminó;
    - `items_done / items_total` si conoce su total;
    - si no lo conoce (malware recorre el disco sin saber cuántos archivos hay), el total
      estimado es el `items` del análisis anterior en ese host, o 0,5 mientras corre si no hay
      análisis anterior.
  - **Peso de un área**:
    - su `duration_ms` en el último `report.json` del historial del host;
    - si no hay historial, una tabla por defecto: malware 40, filesystem 20, app_dependencies 10,
      os_packages 10 y el resto 4 cada una.
  - **Monotonía (FR-002)**: el valor mostrado es `max(anterior, calculado)`. Solo llega a 100 %
    con `scan_finished`.
  - **ETA (FR-003)**: `transcurrido × (1 − p) / p`, suavizada con una media móvil exponencial
    (α = 0,3). Se muestra solo si p ≥ 25 % y han pasado al menos 3 s. Antes muestra
    `estimating…`.
- **Rationale**:
  - Con pesos fijos e iguales, la estimación falla mucho: malware y filesystem son el 60-80 % del
    tiempo.
  - El mismo host repite casi la misma distribución de tiempo entre análisis.
  - Esto apunta a cumplir SC-002 (±30 % en el 80 % de las mediciones) sin preconteos que gasten
    IO.
- **Alternatives considered**:
  - Precontar los archivos para malware: duplica el IO del dominio más caro.
  - Porcentaje por cantidad de áreas terminadas: salta del 10 % al 90 % de golpe y estima mal.

## R2. Dónde se calcula el progreso

- **Decision**: un `progress.Estimator` nuevo en `internal/engine/progress`, alimentado por el
  bus de eventos. El evento `progress` del NDJSON agrega `percent` (0-100) y `eta_ms` (opcional).
  El esquema de eventos sube a v1.1, con campos opcionales.
  - **TUI**: la barra va abajo, con el formato `[███████░░░░] 63%  02:14 elapsed · ~1m20s
    left · malware`.
  - **Texto plano**: la línea periódica agrega `63%` y `~1m20s left`, sin caracteres de dibujo
    (FR-004).
- **Rationale**: un solo cálculo para todos los modos de salida, y probable con eventos
  sintéticos.

## R3. Progreso en la opción 1 del menú (FR-005)

- **Decision**: `scripts/package.sh` muestra `[3/6]` (ya existe) y, solo si stdout es una
  terminal, un indicador que reescribe la línea de la etapa con `\r` cada segundo con su tiempo
  transcurrido (`Validate ..... running 1m12s`). Al terminar se sustituye por la línea final.
  - El indicador es un proceso de fondo que se detiene con `kill` en `run_stage` y en el `trap`.
  - Sin terminal no hay indicador; los logs no cambian.
- **Rationale**: las etapas de make no exponen un porcentaje interno fiable. El tiempo vivo y la
  etapa N de 6 bastan para saber que avanza.

## R4. Plan de soluciones: módulo compartido sin dependencias, también para legacy

- **Decision**: un paquete nuevo `pkg/reportschema/fixplan`, dentro del módulo compartido con el
  flavor legacy y compatible con Go 1.20. Expone `Build(findings, owners) []Fix`, `Diff(prev,
  cur)` y `ID(key)`.
  - El flavor main le pasa `owners` (archivo → paquete) del inventario.
  - El flavor legacy le pasa `nil` y obtiene el plan en su `report.md` (spec: legacy sin vista
    interactiva).
- **Claves de agrupación (FR-007)**:

  | Hallazgos | Clave | Acción |
  |-----------|-------|--------|
  | `os_packages` (vulnerabilidad corregible o sin corrección) | `pkg:<eco>:<name>` | `upgrade` a la mayor `fixed_version` del grupo, que es la mínima que corrige todo (FR-009) |
  | `app_dependencies` | `dep:<eco>:<name>:<location>` | `update_dependency` a la mayor `fixed_version` |
  | `malware` en un archivo de un paquete del SO (`owners[path]`) | `pkg:<eco>:<pkg>` | `reinstall`, o `upgrade` si el paquete también tiene vulnerabilidades: se fusiona en la misma solución |
  | `malware` en una dependencia de aplicación (ruta bajo `node_modules/<n>/`, `site-packages/<n>`, `vendor/<n>`, `.m2/…/<n>/`, `gems/<n>-<v>/`) | `dep:<eco>:<name>:<root>` | `reinstall_dependency` |
  | `malware` sin atribución | `quarantine:<directorio>` | `quarantine`: todos los archivos de ese directorio |
  | `network_ports` | `port:<proto>:<port>` | `close_port` |
  | hardening con evidencia de archivo | `config:<path>` | `edit_config` |
  | kernel / fin de soporte / reinicio | `patch:<tipo>` | `upgrade_os` / `reboot` |
  | resto | `finding:<fingerprint>` | individual (FR-011) |

- **Paquetes sin corrección publicada**: los paquetes del SO que solo tienen vulnerabilidades
  sin versión corregida (y sin malware) se agrupan en UNA solución informativa
  (`pkg-unfixed`, acción `manual`): "Vigilar N paquetes…". Va siempre al final del plan. En la
  estación de desarrollo eran 691 paquetes; listados uno por uno escondían las 10 acciones
  reales (799 hallazgos → 70 soluciones).
- **ID estable**: `FIX-` + 6 caracteres hexadecimales en mayúsculas de `sha256(clave)`. El mismo
  problema tiene el mismo ID entre análisis, lo que permite recapitular (FR-016) y que el botón
  del HTML siga siendo válido.
- **Orden (FR-010)**:
  1. la peor severidad;
  2. si es KEV o hay exposición fuera de loopback (la mayor `priority_score` del grupo);
  3. la cantidad de hallazgos;
  4. el ID.
- **Rationale**:
  - `BuildActionPlan` ya agrupa vulnerabilidades por componente, pero no malware, puertos ni
    configuración, y no es accesible desde legacy.
  - Un módulo compartido evita dos agrupadores divergentes.
- **Alternatives considered**:
  - Extender `internal/findings`: legacy no puede importarlo.
  - Agrupar por regla: mezclaría paquetes distintos.

## R5. Apply: acciones tipadas en Go, no las plantillas de texto

- **Decision**: Apply NO ejecuta los `command:` de las plantillas YAML. Esas cadenas interpolan
  rutas (`'{{.Path}}'`) en una línea de shell, lo que viola la salvaguarda 5. En su lugar, un
  paquete nuevo `internal/apply` implementa un conjunto cerrado de **acciones tipadas**. Cada
  una construye un `argv` fijo:

  | Acción | Familias | Comando (argv, sin shell) |
  |--------|----------|---------------------------|
  | `upgrade`, `reinstall` | debian | `apt-get install -y --only-upgrade <pkg>` / `apt-get install -y --reinstall <pkg>` (precedido de `apt-get update`) |
  | | rhel, oracle, amazon, fedora | `dnf -y upgrade <pkg>` / `dnf -y reinstall <pkg>` (`yum` si no hay dnf) |
  | | suse | `zypper --non-interactive update <pkg>` / `zypper --non-interactive install -f <pkg>` |
  | | alpine | `apk upgrade <pkg>` / `apk fix <pkg>` |
  | | arch | `pacman -S --noconfirm <pkg>` |
  | | darwin | `brew upgrade <formula>` (con el usuario dueño de Homebrew, nunca como root; aplicable solo si pasa la prueba de CI en `macos-14`) |
  | | windows | `winget upgrade --id <id> --silent --accept-source-agreements` (solo apps con id winget; aplicable solo si pasa la prueba de CI en `windows-2022`). Los KB y parches del SO quedan como guía |
  | `quarantine` | todas | implementada en Go: hash, `os.Rename` a `<data-dir>/quarantine/<sha256>.bin`, permisos 0400 y registro de la ruta y permisos originales |

  El resto (`update_dependency`, `reinstall_dependency`, `close_port`, `edit_config`,
  `upgrade_os`, `reboot`) es **solo guía** en esta versión, con el motivo visible:
  "requires project-specific steps" o "may cut access". Así se cumple VII (una plantilla sin
  pruebas por familia solo es guía).
- **Validación (salvaguarda 5)**:
  - el nombre de paquete DEBE existir en el inventario del análisis y cumplir
    `^[A-Za-z0-9][A-Za-z0-9.+_:@~-]{0,127}$`;
  - las rutas de cuarentena DEBEN ser absolutas y limpias (`filepath.Clean`), sin NUL ni salto
    de línea, y existir como archivo regular (no symlink, `Lstat`). No pueden estar dentro de
    los directorios de la herramienta;
  - los binarios del gestor se resuelven a ruta absoluta (`/usr/bin/apt-get`…), igual que en
    `sysexec`.
- **Ejecución**: `exec.CommandContext(abs, args...)` con entorno mínimo
  (`PATH` fijo, `LANG=C`, `DEBIAN_FRONTEND=noninteractive`) y timeout de 30 min por paso. La
  salida se muestra en vivo al operador y en el registro se guardan las últimas 200 líneas.
  - **Primer error**: se detiene (salvaguarda 6).
- **outfscheck**: `internal/apply` es el único paquete, además de `outfs` y `sysexec`, autorizado
  a `exec` y `os.Rename` fuera de outfs. La excepción va explícita en el analizador y en
  `docs/ARQUITECTURA.md`. Un análisis nunca importa `internal/apply`: el paquete `cli/scan` no
  lo enlaza, y una prueba de grafo de imports lo verifica.

## R6. Confirmación, TTY, desactivación y registro

- **Confirmación (salvaguarda 3)**: el operador escribe el ID exacto (`FIX-3A9C1E`). Cualquier
  otra cosa cancela. Las acciones de impacto (`quarantine` de más de 10 archivos, `reinstall` de
  paquetes esenciales como libc, kernel o openssh) muestran además
  `WARNING: <impacto>`.
- **Operador presente (salvaguarda 1)**: stdin y stdout deben ser terminales (`term.IsTerminal`).
  Si no lo son, falla con código 10 y `Apply needs an interactive terminal`. Tampoco hay flag
  `--yes` para Apply.
- **Desactivación (salvaguarda 10)**: Apply queda deshabilitado con cualquiera de:
  - el flag `--no-apply`;
  - la variable `SA_NO_APPLY=1`;
  - un archivo `no-apply` junto al binario o en la raíz del paquete (política del paquete: zips
    "solo guía");
  - el archivo de política del servidor `/etc/server-analytic/no-apply` (Unix) o
    `%ProgramData%\server-analytic\no-apply` (Windows), que bloquea Apply para cualquier copia
    de la herramienta en ese servidor.
- **Privilegios**: si la solución requiere administrador y el proceso no lo es, el intento queda
  `refused` (`Apply needs administrator rights: run with sudo / as Administrator`) antes de la
  vista previa.
- **Registro (salvaguarda 8)**: `<data-dir>/fixes/actions.ndjson`, escrito con `outfs` en modo
  append y permisos 0600. Una línea por intento con:
  - `ts`, `user`, `host_id` y `fix_id`;
  - `action` y `argv` de cada paso, con su `exit_code` y la cola de su salida;
  - `verification` (resuelto o no) y `rescan` (resueltos/total);
  - `outcome` (`applied`, `failed`, `cancelled` o `refused`).

## R7. Verificación y re-análisis (salvaguarda 7, FR-015e)

- **Decision**: después de aplicar, se ejecuta la verificación de la acción:
  - **paquete**: se vuelve a leer la versión instalada con el inventario de solo lectura;
  - **cuarentena**: `Lstat` de la ruta original.

  Después se re-analizan **solo los dominios** de los hallazgos de la solución
  (`os_packages`, `malware`…), en memoria, con el mismo motor y los mismos detectores. El
  resultado se compara con los fingerprints de la solución: `resolved N of M findings`. Se
  registra en `actions.ndjson` (`rescan`).
  - **No** se guarda en el historial ni genera `report.json`: un análisis parcial en el historial
    haría que la recapitulación diera por resueltas las soluciones de los dominios no
    re-analizados, y dejaría al estimador de progreso sin los pesos de esos dominios.
- **Rationale**: reutiliza el motor (cero código de detección nuevo). La evidencia completa
  llega con el siguiente análisis normal, que sí va al historial.

## R8. Vista interactiva: `server-analytic fix`

- **Decision**: un subcomando nuevo con Bubble Tea, igual que `guide`, que ya es dependencia:
  - `fix` (sin argumentos): abre la lista de soluciones del último análisis.
  - `fix <FIX-ID>`: abre directamente el detalle de esa solución. Es lo que copia el botón del
    HTML.
  - `fix --list`: imprime el plan en texto (para pegar en un ticket).
  - Teclas: `↑/↓` mover, `enter` detalle, `a` Apply (si está disponible), `d` done, `s` skip,
    `c` copiar los comandos, `f` filtrar por severidad, `q` salir.
  - Marcas `done`/`skip` en `<data-dir>/fixes/state.json` (FR-013).
  - La navegación va en inglés y el contenido (riesgo y pasos) sale de las plantillas
    existentes, en español (supuesto de la spec).
- **Integración**:
  - el menú agrega `3) Fix problems on this machine`, que ejecuta `make fix` →
    `scripts/fix.sh` → `bin/server-analytic fix`;
  - `run.sh` y `run.bat`: `./run.sh fix [FIX-ID]`; al terminar un análisis interactivo
    preguntan `Open the fix plan now? [y/N]`.

## R9. Reporte: sección de soluciones y botón "Fix" estático

- **Decision**: `report.json` agrega `fix_plan` (opcional) y `schema_version` pasa a 1.1.0. Es un
  cambio aditivo, y `fleet` acepta 1.x.
  - El HTML agrega la sección "Plan de soluciones" arriba del detalle.
  - Cada solución y cada hallazgo de esa solución tienen un botón **Fix** que copia el comando
    con `navigator.clipboard` y, como alternativa, selecciona el texto.
  - El comando depende de cómo se lanzó el análisis: `run.sh` exporta `SA_LAUNCHER=run.sh` →
    `sudo ./run.sh fix FIX-…`; desde Windows `run.bat fix FIX-…`; directo, la ruta del binario.
  - El HTML sigue sin red ni servicios (Principio I) y con la CSP actual.

## R10. Garantía de solo lectura del análisis (SC-008, VII)

- **Decision**: una prueba de integración nueva en contenedor:
  1. crear un marcador;
  2. correr un análisis completo;
  3. buscar con `find / -xdev -newer marcador` (excluyendo los directorios de la herramienta,
     `/proc`, `/sys` y `/dev`).

  El resultado DEBE ser vacío. Otra prueba de grafo de imports verifica que el camino de `scan`
  no alcanza `internal/apply`.
