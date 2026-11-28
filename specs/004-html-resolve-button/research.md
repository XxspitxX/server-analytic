# Research: Botón "Resolver" en el reporte HTML

Sin NEEDS CLARIFICATION pendientes. Decisiones de gobierno ya tomadas:

- enlace propio registrado (opción A);
- forma exacta `server-analytic://fix/<FIX-ID>?host=<host_id>` (constitución 2.1.1).

## R1. Registro del enlace en Linux: archivos XDG escritos por la herramienta, sin comandos externos

- **Decision**: `server-analytic fix --register-link` escribe dos cosas en la configuración del
  **usuario actual**:
  1. `~/.local/share/applications/server-analytic-fix.desktop` (archivo nuevo), con:
     - `Type=Application`, `NoDisplay=true`, `Terminal=false`;
     - `MimeType=x-scheme-handler/server-analytic;`;
     - `Exec="<binario absoluto>" fix --from-link %u --output-dir "<abs>" --data-dir "<abs>"`.
  2. La línea `x-scheme-handler/server-analytic=server-analytic-fix.desktop;` en la sección
     `[Default Applications]` de `~/.config/mimeapps.list`. Si el archivo no existe, se crea.

  Lo que se creó queda anotado en `~/.local/share/server-analytic/link-registration.json`:
  - qué archivos creó;
  - si `mimeapps.list` existía;
  - la línea exacta agregada.

  `--unregister-link` lee ese registro y deshace exactamente eso: borra el `.desktop`, quita
  solo esa línea (o borra `mimeapps.list` si lo creó la herramienta) y borra el registro.
  Constitución III, "Integraciones de escritorio".
- **Rationale**:
  - `xdg-open`, GNOME, KDE, Firefox y Chrome resuelven `x-scheme-handler/*` con
    `mimeapps.list` y los `.desktop` de `~/.local/share/applications`.
  - Escribirlos directamente evita ejecutar `xdg-mime` o `update-desktop-database`, que tocan
    archivos compartidos (`mimeinfo.cache`) que después no se podrían restaurar con exactitud.
  - Las escrituras pasan por `outfs`, con raíces limitadas a esos tres directorios.
- **Seguridad**:
  - Los valores del `Exec` se citan según la especificación Desktop Entry (comillas dobles;
    se escapan `"`, `` ` ``, `$` y `\`).
  - Se rechazan rutas con saltos de línea o caracteres de control.
  - Ejecutado como root (con `sudo`), `--register-link` se niega: `Run without sudo: the link is
    registered for your desktop user.` Registrarlo para root dejaría al usuario del escritorio
    sin enlace y escribiría en el home de root.
- **Alternatives considered**:
  - `xdg-mime default`: cómodo, pero no tiene "unset" y reescribe `mimeapps.list` a su manera.
  - Un `.desktop` sin línea por defecto: depende de `mimeinfo.cache`, que es compartido.

## R2. Recepción del enlace: validar fuera de la terminal y decidir dentro

- **Decision**: el escritorio ejecuta `server-analytic fix --from-link <url> --output-dir …
  --data-dir …`, sin terminal.
  1. **Validación estricta de la forma**, antes de abrir nada:
     `^server-analytic://fix/(FIX-[0-9A-F]{6})/?\?host=([0-9a-f]{64})$` (se tolera una barra
     final antes de `?`, que agregan algunos navegadores). Si no coincide, no se abre nada y
     se anota en `~/.cache/server-analytic/link.log` (FR-010).
  2. Se abre **una terminal** con argv separados:
     `<terminal> <flag-exec> <binario> fix --link-session <FIX-ID> <host> --output-dir … --data-dir …`.
  3. **Dentro de la terminal** (ya hay TTY):
     - Se compara `host` con el host del equipo (`platform.Detect`, sin privilegios). Si no
       coincide: `This report belongs to another machine (host …). On that server run: sudo
       ./run.sh fix <FIX-ID>`, luego `Press Enter to close`, y no se hace nada más (FR-004).
     - Se toma un candado por solución en `$XDG_RUNTIME_DIR` (o `/tmp`) con `O_EXCL`. Un
       segundo clic sobre la misma solución abierta muestra `This fix is already open in
       another window.` (caso borde del doble clic).
     - Si no es root, la terminal re-ejecuta `sudo <binario> fix <FIX-ID> --output-dir …
       --data-dir … --wait`: `sudo` pide la contraseña en la misma terminal, con el operador
       presente. Si ya es root, ejecuta `fix` directamente.
     - `--wait`: al terminar la vista (o Apply), `Press Enter to close`, para que se pueda leer
       el resultado antes de que la ventana se cierre.
- **Rationale**:
  - La vista previa y la confirmación son las de `fix <FIX-ID>` (funcionalidad 003): las
    salvaguardas de Apply no cambian.
  - Validar antes de abrir la terminal evita que enlaces basura abran ventanas.
  - El host se compara dentro de la terminal porque el rechazo tiene que verse.
- **Alternatives considered**:
  - Comparar el host antes de abrir la terminal: el rechazo sería invisible para el operador.
  - Pedir privilegios con pkexec: diálogo gráfico fuera de la terminal, contra S1.

## R3. Qué terminal abrir

- **Decision**: la primera disponible en rutas del sistema, en este orden:

  | Terminal | Flag |
  |----------|------|
  | `x-terminal-emulator` (alternativas de Debian/Ubuntu) | `-e` |
  | `gnome-terminal` | `--` |
  | `konsole` | `-e` |
  | `xfce4-terminal` | `-x` |
  | `kitty` | sin flag |
  | `alacritty` | `-e` |
  | `xterm` | `-e` |

  Si no hay ninguna: `notify-send` (si existe) con `No terminal found: run sudo ./run.sh fix
  <ID>`, y una línea en `link.log` (FR-013). La variable `SA_TERMINAL` (ruta absoluta y flag)
  permite elegir otra y la usan las pruebas.
- **Rationale**: cubre GNOME, KDE, XFCE y los escritorios ligeros sin dependencias. Los
  binarios se resuelven a ruta absoluta, igual que en Apply.

## R4. El botón en el HTML

- **Decision**: el botón **Fix** pasa a llamarse **Resolver**. Al pulsarlo:
  1. copia el comando (`fix_command`), como respaldo;
  2. navega a `server-analytic://fix/<FIX-ID>?host=<host_id>` (`location.href`);
  3. muestra bajo el botón: `Si no se abrió una terminal, el enlace no está registrado en este
     equipo: el comando ya está copiado, péguelo en la terminal del servidor. Para registrarlo:
     server-analytic fix --register-link`.

  En reportes legacy (sin `fix_command`), en soluciones de tipo "vigilar" y en reportes de
  macOS o Windows, el botón conserva el comportamiento de copiar o mostrar (FR-008).
- **Rationale**:
  - Una página no puede saber si el enlace está registrado. Copiar primero garantiza que, si
    no se abre nada, el operador ya tiene el comando (FR-005).
  - La navegación a un esquema propio no la bloquea la CSP actual (`default-src 'none'`, sin
    `navigate-to`). No hay peticiones de red ni servicios (Principio I).
- **Alternatives considered**: un `<a href>` directo sin JS. Funciona, pero sin copiar como
  respaldo ni mostrar el aviso.

## R5. Dónde vive el código y la regla de imports

- **Decision**: un paquete nuevo `internal/desktop` (solo `linux`; en otros sistemas, stubs que
  devuelven "not supported") con:
  - `Register`, `Unregister`, `ParseLink` y `OpenTerminal`;
  - escritura con `outfs`;
  - `exec` solo de la terminal y de `notify-send`, con argv absoluto.

  `outfscheck` lo agrega a la lista permitida con el motivo (constitución III, "Integraciones
  de escritorio"). La prueba de imports se amplía: solo `internal/cli/fix_link.go` importa
  `internal/desktop`, y ningún paquete del análisis depende de él.
- **Rationale**: aísla en un paquete auditable el único código que toca la configuración del
  escritorio, igual que `internal/apply` con el sistema.

## R6. Pruebas sin entorno gráfico

- **Decision**:
  - **Unitarias**:
    - `ParseLink` con entradas maliciosas (otros esquemas, parámetros extra, `;`, `$()`,
      saltos de línea, `%0a`, ID en minúsculas, host corto);
    - cita del `Exec`;
    - alta y baja exacta en un `HOME` temporal (con y sin `mimeapps.list` previo, y con otras
      líneas que deben quedar intactas);
    - selección de terminal;
    - host distinto y candado de doble clic.
  - **De extremo a extremo sin GUI**: un `HOME` temporal y
    `SA_TERMINAL=<script que registra su argv y ejecuta el comando con script(1)>`. Se ejecuta
    el `Exec` del `.desktop` registrado con un enlace válido y se verifica que la vista de la
    solución se abrió y que, sin confirmación, no cambió nada.
  - **Manual en la estación** (escritorio real): `xdg-open 'server-analytic://fix/…'` y clic
    en el botón del `report.html` en el navegador.
