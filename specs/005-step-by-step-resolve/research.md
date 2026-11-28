# Research: Resolución guiada paso a paso

Sin NEEDS CLARIFICATION. Base existente:

- `internal/apply` (Session, acciones tipadas, verificación, re-análisis y registro);
- `internal/ui/fixui` (vista del plan; la confirmación devuelve un `ApplyRequest` que la CLI
  ejecuta fuera de Bubble Tea);
- las plantillas de remediación por familia;
- el enlace "Resolver" (`fix <ID> --wait`).

## R1. Sesión por líneas en la terminal, no dentro de Bubble Tea

- **Decision**: la sesión paso a paso es un diálogo por líneas (`Session.RunSteps` en
  `internal/apply/steps.go`) que lee de un `io.Reader` y escribe en un `io.Writer`. La vista
  `fix` solo la **elige**: la tecla `r` en el detalle → confirmación escribiendo el ID →
  `ApplyRequest{Mode: "steps"}` → la CLI corre la sesión fuera de la vista. También se inicia
  directamente con `fix <ID> --steps`.
- **Rationale**:
  - La salida en vivo del gestor de paquetes y la shell del operador necesitan la terminal
    entera; dentro de Bubble Tea habría que suspender y restaurar la vista en cada paso.
  - Un diálogo por líneas se prueba completo con entrada simulada, sin TTY.
  - Es el mismo patrón que Apply (funcionalidad 003).
- **Alternatives considered**:
  - Una vista Bubble Tea por paso con `tea.ExecProcess` para la shell: más pantallas y más
    estado, y el mismo resultado.

## R2. De dónde salen los pasos y cómo se fusionan

- **Decision**: `BuildSteps(fix, rep *Finding, family)` arma la lista en este orden:
  1. **Pasos ejecutables**, si la solución es aplicable en este host (`fixplan.Applyable` y
     `Enabled`): los `argv` de las acciones tipadas de Apply, uno por paso, con su descripción en
     español:

     | Acción | Pasos |
     |--------|-------|
     | `upgrade` (debian) | `Actualizar el índice de paquetes` (apt-get update) → `Actualizar <pkg> a la versión corregida` |
     | `reinstall` | `Reinstalar <pkg> desde los repositorios` |
     | `quarantine` | un paso: `Mover N archivo(s) a cuarentena (no se borran)` |

  2. **Pasos de la guía**: los `RemediationStep` del hallazgo representativo (para `upgrade`,
     el que pide `to_version`), renderizados para la familia del host:
     - con comando → paso **manual**;
     - sin comando → paso **informativo** (se lee y se continúa).
  3. **Fusión, sin duplicar** (spec, supuestos): se descarta un paso de guía si su comando hace
     lo mismo que un paso ejecutable presente:
     - `upgrade`/`reinstall`: el comando de guía contiene el nombre del paquete y un verbo de
       gestor (`apt-get install`, `apt-get upgrade`, `dnf|yum upgrade|reinstall`, `zypper
       update|install`, `apk upgrade|fix`, `pacman -S`), o es solo la actualización del índice
       (`apt-get update`, `apk update`);
     - `quarantine`: el comando de guía mueve el archivo (`mv `, `Move-Item`).

     La regla se prueba con las plantillas reales de cada familia.

     **Posición** (decidido al implementar): los pasos de la acción ocupan el lugar del primer
     paso de guía que se ocultó; si no se ocultó ninguno, van primero. Así la cuarentena queda
     después de "quitar permisos", en el mismo orden que la guía.

  El "por qué" de cada paso: el riesgo de la solución (al inicio) y la nota del paso, si existe.
- **Rationale**:
  - Reutiliza lo que ya existe (plantillas y acciones) sin inventar contenido.
  - Respeta la constitución (III): lo ejecutable sale solo de acciones tipadas; el texto de las
    plantillas nunca se ejecuta.
- **Alternatives considered**:
  - Etiquetar a mano cada paso de las plantillas como ejecutable: mucho mantenimiento, y mezcla
    texto con ejecución.

## R3. Opciones por paso y confirmación

- **Decision**: prompt por paso, sin opción por defecto (Enter vuelve a preguntar):

  | Tipo de paso | Opciones |
  |--------------|----------|
  | Ejecutable | `[r] run  [m] do it myself  [s] skip  [q] stop` |
  | Manual | `[m] do it myself  [s] skip  [q] stop` |
  | Informativo | `[c] continue  [q] stop` |

  `r` muestra el comando y pide `Run this step? type y to confirm:`; cualquier otra cosa vuelve
  al menú del paso (S3, constitución III "Modo paso a paso").

  - Antes de cualquier confirmación se imprime `Steps (N):` con la lista exacta de pasos (tipo y
    comando), como exige S3: vista previa antes de la confirmación escrita.
  - **Lectura**: una línea por prompt, byte a byte, sin lectura adelantada y sin lector en
    segundo plano. Así nunca queda una lectura pendiente mientras la shell del operador o un
    comando usan la terminal, y no se le roban teclas.
  - El lector es `internal/termio.Lines`, una sola instancia sobre stdin compartida por la
    sesión y la pausa `--wait`. Si una interrupción deja una lectura pendiente, la siguiente
    llamada recibe ese resultado en lugar de abrir otra lectura; por eso un solo Enter cierra
    la terminal del enlace.
  - La sesión empieza con `Type FIX-XXXXXX to start (anything else cancels):`. Si viene de la
    vista `fix`, esa confirmación ya se hizo allí (con el mismo texto) y no se repite.
  - Las advertencias de impacto (`Preview`) se muestran antes del paso ejecutable al que
    afectan.
- **Rationale**: cumple S3 por solución y por paso, y que Enter nunca confirme (FR-004).

## R4. "Hacerlo yo": la shell del operador

- **Decision**: `m` imprime un aviso y abre la shell:

  ```text
  ── Your shell ── run the command below, then type `exit` to come back:
    $ <comando>
  ```

  El comando también se copia por OSC 52 (como en `fix`). Luego se ejecuta la shell del
  operador como proceso hijo, con stdin/stdout/stderr heredados:

  - `$SHELL` si es una ruta absoluta que existe y figura en `/etc/shells`;
  - si no, `/bin/sh`;
  - en Windows, `%COMSPEC%`.

  No se le pasa ningún comando ni entrada: la herramienta no escribe en ella. Al salir:
  `Did you complete this step? [y] yes  [n] no, back to the step  [s] skip`.

  Si la shell no se puede abrir (no existe o falla al arrancar), se muestra el comando y se
  pregunta lo mismo. Sin TTY la sesión ni empieza (S1).

  La shell corre con los privilegios del proceso (con `sudo` si la sesión se abrió así); el
  aviso lo dice: `This shell runs as <user>.`.
- **Ubicación**: dentro de `internal/apply` (ya autorizado por outfscheck), porque forma parte
  del "modo paso a paso" de Apply (constitución III).
- **Rationale**: es lo que exige la constitución 2.2.0. El operador teclea; la herramienta solo
  abre su shell.

## R5. Fallos, interrupción y registro

- **Decision**:
  - **Fallo**: si un paso ejecutable termina con código ≠ 0, la sesión muestra `Step N failed
    (exit X)` y las últimas 20 líneas, y ofrece `[r] retry  [m] do it myself  [s] skip  [q]
    stop`. Reintentar pide otra vez la confirmación del paso.
  - **Interrupción**: Ctrl+C o SIGTERM terminan la sesión sin ejecutar más pasos. Se registra
    `interrupted`.
  - **Registro**: una línea `ApplyAttempt` por sesión en `actions.ndjson`, con:
    - `mode: "steps"`;
    - `outcome`: `completed`, `stopped`, `interrupted`, `cancelled` o `refused`;
    - `steps[]` con `kind` (`run`/`manual`/`info`), `status` (`done`/`done_manually`/`skipped`/
      `failed`), `description`, `command` (el texto, para los manuales), `argv`, `exit_code` y
      `output_tail`;
    - `verification` y `rescan` al final.
  - **Sesión anterior**: al empezar se lee la última sesión `steps` de esa solución en el
    registro, y cada paso muestra `(previous session: done manually)` o el estado que tenía.
- **Rationale**: FR-007, FR-009 y el caso borde de interrupción. Un solo registro, ya auditado.

## R6. Sin Apply o sin privilegios

- **Decision**: si `Enabled(fix)` es falso (`no-apply`, política, sin admin o familia no
  verificada), todos los pasos ejecutables se presentan como manuales con su comando. Al inicio
  se muestra `Running steps from the tool is disabled: <motivo>. You can still do every step
  yourself.` (FR-010).
