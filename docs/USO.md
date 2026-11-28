# Guía de uso de server-analytic

## Uso rápido: dos opciones

Ejecute `make` en el equipo de desarrollo. El menú tiene solo dos opciones (en inglés):

```text
  1) Build package for servers
  2) Scan this machine
  0) Exit
```

### Opción 1: preparar el zip para los servidores

Elija `1` y espere. Sin preguntar nada, la herramienta:

1. crea las llaves de firma si no existen;
2. actualiza la base de vulnerabilidades si tiene más de 7 días;
3. ejecuta todas las validaciones de seguridad y calidad (si una falla, se detiene y no genera
   zip);
4. compila para todos los sistemas, incluidos los antiguos;
5. firma los checksums y genera el SBOM de cada binario;
6. arma `dist/server-analytic-<versión>.zip`.

Al final muestra una línea por etapa y dónde quedó el zip. El detalle de cada etapa queda en
`dist/logs/`. Si una etapa falla, la línea `Action:` dice qué hacer.

Después, en cada servidor:

1. Copie el zip y descomprímalo.
2. Ejecute en la carpeta:
   - Linux o macOS: `sudo ./run.sh`
   - Windows: clic derecho en `run.bat` y luego "Ejecutar como administrador".
3. Abra `reports/<servidor>-<fecha>/report.html`.

No hay nada que instalar ni llaves que manejar en los servidores.

### Opción 2: analizar este equipo

Elija `2`. Compila si hace falta, carga la base firmada (si ya ejecutó la opción 1) y analiza el
equipo con las incidencias en vivo. Al final muestra los contadores por severidad y la ruta del
reporte. Para un análisis completo, ejecútelo con privilegios de administrador.

### Corregir los problemas (manual, fuera del menú)

La corrección no está en el menú: se inicia a mano con `sudo ./run.sh fix` en un servidor
(`run.bat fix` en Windows) o `make fix` en el repositorio. Verá el **plan de
soluciones**: cada solución agrupa todos los hallazgos que se corrigen con la misma acción.
Por ejemplo, 100 alertas de malware dentro de un paquete se convierten en **una** solución
("reinstalar ese paquete"), y 40 vulnerabilidades de un paquete en "actualizarlo a la versión
X" (la mínima que corrige todas).

**Dependencias de aplicaciones: la guía depende de dónde se encontró** (spec 007). La misma
dependencia vulnerable se corrige distinto según dónde está, y la solución lo dice:

| Dónde se encontró | Qué indica la solución | Ejemplo |
|---|---|---|
| Programa ya compilado de un paquete del sistema | Actualizar ese paquete con el gestor de la distribución | `sudo apt-get update && sudo apt-get install --only-upgrade <paquete>` |
| Programa de snap, flatpak o Homebrew | Actualizar la aplicación con su gestor | `sudo snap refresh <nombre>`, `brew upgrade <fórmula>` |
| Programa de un proveedor (por ejemplo una CLI en `~/.local/share/<App>`) | Actualizar o reinstalar esa aplicación, o borrarla si no se usa. **Sin comando**: depende del proveedor | Una sola solución por aplicación, con todos sus programas listados |
| Programa con su código en el equipo | Actualizar la dependencia en la carpeta del código y volver a compilar | `cd '<código>'` + `go get <módulo>@v<versión> && go mod tidy` |
| Paquete instalado en un entorno de Python | Actualizarlo **con el intérprete de ese entorno**, con su ruta completa | `'<entorno>/bin/python' -m pip install --upgrade '<paquete>>=<versión>'` (en Windows, `& "<entorno>\Scripts\python.exe" …`) |
| Python de la distribución | Actualizar el paquete de la distribución, nunca con pip | `sudo apt-get install --only-upgrade python3-<paquete>` |
| Archivo de dependencias de un proyecto | Dejar la versión escrita en el archivo (manifiesto y lockfile). Una dependencia transitiva no se agrega como directa | `npm install <paquete>@<versión>`, o `"overrides"` si es transitiva; en `requirements.txt`, la línea exacta que hay que cambiar |
| Instalación del propio lenguaje (por ejemplo un SDK de Go viejo) | Actualizar o borrar esa instalación | Sin comando |
| Archivo de prueba (`testdata/`, `fixtures/`) | Se informa como Info, fuera del plan. Si esa carpeta se despliega, hay que tratarlo como real | — |

En todas, el título, los pasos y la verificación usan **una sola versión**: la mínima que corrige
todos los avisos. Si es una versión de desarrollo, el título lo dice ("(versión de
desarrollo)") y la nota recomienda la primera versión publicada. Cada solución trae una
verificación que usa el mismo intérprete, gestor o archivo que el paso. Al terminar Apply o el
modo paso a paso, si algo sigue vulnerable, se lista con su ruta ("Not resolved: still
vulnerable at …").

> Cambio de IDs: las soluciones de programas de un mismo dueño ahora se agrupan, así que sus IDs
> (`FIX-…`) cambian respecto de reportes anteriores a la spec 007. Las marcas "hecha/omitida"
> de esas soluciones no se trasladan.

| Tecla | Acción |
|-------|--------|
| `↑`/`↓`, `enter` | Moverse y abrir el detalle (riesgo, pasos para este sistema, verificación) |
| `a` | **Apply**: aplicar la solución en este servidor (si es aplicable) |
| `r` | **Resolver paso a paso** (ver abajo); disponible en toda solución, aplicable o solo guía |
| `d` / `s` | Marcar como hecha / omitida (se conserva entre sesiones) |
| `c` | Copiar los comandos |
| `f` | Filtrar por severidad |
| `q` | Salir |

En `report.html`, cada solución y cada hallazgo tienen un botón **Fix**: copia el comando
(`sudo ./run.sh fix FIX-XXXXXX`) para pegarlo en la terminal del servidor. El reporte nunca
ejecuta nada por sí mismo.

**Modo Apply (constitución v2.0.0, Principio III).** Solo con la persona presente en la
terminal, una solución a la vez:

1. muestra los comandos exactos que se ejecutarán;
2. hay que **escribir el ID** de la solución para confirmar (cualquier otra cosa cancela);
3. se detiene ante el primer error;
4. verifica el resultado y vuelve a analizar lo afectado ("Resolved N of M findings");
5. registra cada intento en `<data-dir>/fixes/actions.ndjson`.

Hoy aplica actualizaciones y reinstalaciones de paquetes del sistema (Debian/Ubuntu, RHEL,
Rocky, Alma, Fedora, Oracle, Amazon, openSUSE, Alpine y Arch) y la cuarentena de archivos con
malware, que se **mueven** a `<data-dir>/quarantine/` (nunca se borran). Dependencias de
aplicaciones, puertos, configuración, macOS y Windows quedan como guía (el motivo se muestra en
cada solución).

Para **deshabilitar Apply**:

- en un servidor, para cualquier copia de la herramienta: cree `/etc/server-analytic/no-apply`
  (Windows: `%ProgramData%\server-analytic\no-apply`);
- en un paquete: ponga un archivo vacío `no-apply` junto a `run.sh`;
- en una sesión: `fix --no-apply` o `SA_NO_APPLY=1`.

**Resolver paso a paso (constitución v2.2.1, Principios III y IV).** Recorre una solución un
paso a la vez, con la terminal explicando qué hace cada paso, por qué y el comando exacto para
este sistema. Se inicia de tres formas:

- `sudo ./run.sh fix FIX-XXXXXX --steps` en el servidor (`run.bat fix FIX-XXXXXX --steps` en
  Windows) o `server-analytic fix FIX-XXXXXX --steps`;
- la tecla `r` en el detalle de una solución (`fix`);
- el botón **Resolver** del reporte, que abre esa vista: ahí, `r`.

Primero muestra la **lista completa de pasos** (`Steps (N):`) y después pide escribir el ID de
la solución. Por cada paso:

| Opción | Qué hace |
|--------|----------|
| `r` run | Solo en los pasos respaldados por las acciones propias de la herramienta (actualizar o reinstalar el paquete, cuarentena). Pide `y` para confirmar ese paso; Enter nunca confirma |
| `m` do it myself | Abre **su** shell (`$SHELL` si figura en `/etc/shells`; si no, `/bin/sh`), con el comando a la vista y copiado. La herramienta no escribe nada en ella; escriba `exit` para volver y responda si el paso quedó hecho |
| `s` skip | Salta el paso |
| `q` stop | Termina la sesión sin ejecutar nada más |
| `c` continue | En los pasos informativos (sin comando) |

Los comandos de texto de la guía **nunca** los ejecuta la herramienta: son pasos "do it
myself". Si un paso falla, la sesión se detiene en él y ofrece `retry`, `do it myself`, `skip` o
`stop`. Al terminar verifica la solución, vuelve a analizar lo afectado ("Resolved N of M
findings") y muestra un resumen por paso. Cada paso queda en `<data-dir>/fixes/actions.ndjson`
(`mode: steps`); la sesión siguiente muestra qué se hizo en la anterior. Con Apply deshabilitado
o sin privilegios, todos los pasos son "do it myself".

```text
Resolve FIX-3A9C1E · Actualizar openssl a 3.0.15 · 41 findings
Running steps from the tool: enabled (as root)

Steps (3):
  1. run     $ /usr/bin/apt-get update
  2. run     $ /usr/bin/apt-get -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold install -y --only-upgrade openssl
  3. manual  $ sudo needrestart -r l || sudo systemctl daemon-reexec

Type FIX-3A9C1E to start (anything else cancels): FIX-3A9C1E

── Step 1 of 3 · run ───────────────────────────────
Actualizar el índice de paquetes.
  $ /usr/bin/apt-get update
[r] run  [m] do it myself  [s] skip  [q] stop > r
Run this step? type y to confirm: y
…
```

| Código de `fix FIX-XXXXXX --steps` | Significado |
|------------------------------------|-------------|
| 0 | Completada, todo resuelto |
| 1 | Completada con hallazgos pendientes |
| 2 | Un paso falló y se detuvo la sesión |
| 3 | Cancelada (ID incorrecto) o detenida |
| 10 | Uso inválido, sin análisis, solución inexistente o sin terminal interactiva |
| 130 | Interrumpida (Ctrl+C) |

**Resolver con un clic (Linux con escritorio).** El botón **Resolver** de `report.html` puede
abrir directamente una terminal con la solución, si se registra el enlace una vez por equipo
(**sin** `sudo`, porque se registra para el usuario del escritorio):

```bash
bin/server-analytic fix --register-link     # desde el repositorio
./run.sh fix --register-link                 # desde el zip
```

Crea `~/.local/share/applications/server-analytic-fix.desktop` y agrega una línea a
`~/.config/mimeapps.list` (lo informa al registrar). La terminal es la que elige el escritorio
(`xdg-terminal-exec`, o `x-terminal-emulator` con la opción correcta para la terminal real, por
ejemplo Ptyxis en Ubuntu); se puede forzar con `SA_TERMINAL="/ruta/absoluta [flag]"`.

El navegador no puede saber si el enlace está registrado, y un enlace `server-analytic://` sin
registrar hace que el sistema ofrezca buscar una aplicación en la tienda. Por eso el primer clic en
**Resolver** solo copia el comando y muestra, debajo de esa solución, cómo registrar el enlace.
Después de registrarlo, pulse **Ya lo registré: abrir la terminal**: ese navegador lo recuerda y
desde entonces **Resolver** abre la terminal directamente:

1. el navegador pide permiso para abrir el enlace `server-analytic://`;
2. se abre una terminal y `sudo` pide la contraseña;
3. se ve la vista de esa solución; con `a` aparecen los comandos y hay que escribir el ID para
   aplicarla, y con `r` se resuelve paso a paso;
4. "Press Enter to close" al final.

Si aun así aparece la tienda de aplicaciones, pulse **Volver a solo copiar** en el aviso. Si el
reporte es de **otro equipo**, la terminal se niega y muestra el comando para el servidor
correcto. En macOS y Windows (como servidor o como equipo donde se abre el reporte), o en
servidores sin escritorio, el botón solo copia el comando. Para quitarlo: `fix --unregister-link`, que borra
exactamente lo que se creó.

**Progreso.** Durante el análisis, la barra muestra el porcentaje, el tiempo transcurrido, el
tiempo restante estimado (desde el 25 %) y el área en curso. La estimación aprende del análisis
anterior del mismo servidor, así que es más precisa desde la segunda vez.

## Opciones avanzadas

`make help` lista todos los objetivos individuales (`build`, `test`, `lint`, `scan`, `fleet`,
etc.). Siguen funcionando igual, para automatizar.

**Llaves.** La opción 1 crea dos pares de llaves en `keys/`:

- `sa-db`: firma la base; su parte pública se compila dentro de los binarios.
- `sa-release`: firma el `SHA256SUMS` del zip; su parte pública viaja como `release.pub`.

Respalde los dos `*.key` en un lugar seguro y no los copie nunca a los servidores.

El resto de esta guía detalla el uso directo del binario.

`server-analytic` analiza **un servidor desde dentro**:

- Se copia un único ejecutable al equipo y se ejecuta allí mismo.
- No abre conexiones de red ni puertos, y no necesita llaves SSH.
- No modifica el sistema: solo escribe sus reportes en su propio directorio.

## 1. ¿Qué binario uso?

| Sistema | Binario |
|---------|---------|
| Linux con kernel ≥ 3.2 (cualquier distribución), x86 o ARM de 64/32 bits | `server-analytic_linux_<arquitectura>` |
| Windows 10 / Server 2016 o superior | `server-analytic_windows_<arquitectura>.exe` |
| macOS 13 o superior | `server-analytic_darwin_<arquitectura>` |
| ChromeOS | El binario de Linux, **dentro del entorno Linux (Crostini)**. Analiza el contenedor Linux, no ChromeOS |
| CentOS/RHEL 6, Windows 7 / Server 2008 R2–2012 R2, macOS 10.13–12 | `server-analytic-legacy_*` (alcance reducido, ver §8) |

`server-analytic doctor` le dice si el equipo necesita el binario legacy.

## 2. Preparar el servidor

1. Copie al servidor el binario y la base de vulnerabilidades (`latest.sadb`), por el canal
   autorizado de su organización.
2. Verifique los checksums: `sha256sum -c SHA256SUMS`.
3. Importe la base. Se verifica su firma antes de activarla:

```bash
sudo ./server-analytic db import latest.sadb
sudo ./server-analytic db status
```

Si la base está alterada, se rechaza (código 13) y la anterior sigue activa. Una base de más de
7 días se marca como **desactualizada** en vivo y en el reporte.

## 3. Analizar

```bash
sudo ./server-analytic scan
```

- **En vivo:** las incidencias de severidad Media o superior aparecen en cuanto se detectan.
  Abajo hay un panel con el estado de cada área, los contadores por severidad y el tiempo
  transcurrido. Las de severidad Baja e Info solo se cuentan y quedan en el reporte. Cambie el
  umbral con `--live-min-severity low|info|high|critical`.
- **Sin terminal** (cron o redirección): la salida pasa a una línea por incidencia, con una línea
  de progreso cada 5 s. Con `--live-format ndjson` se emiten eventos JSON por stdout.
- **Sin privilegios de administrador:** el análisis sigue, y el reporte indica qué
  verificaciones se omitieron.

Opciones útiles:

| Opción | Uso |
|--------|-----|
| `--skip malware,filesystem` | Excluir áreas |
| `--domains os_packages,network_ports` | Analizar solo algunas áreas |
| `--full-disk` | Buscar malware en todo el disco (pide confirmación; con `--yes` en modo no interactivo) |
| `--cpus 2` | Usar más núcleos (por defecto 1, con prioridad baja de CPU e IO) |
| `--output-dir /ruta` | Dónde escribir los reportes (por defecto `./server-analytic-out`) |
| `--require-db` | Falla con código 13 si no hay base de vulnerabilidades |

Las 10 áreas que se analizan:

1. Paquetes del SO.
2. Dependencias de aplicaciones.
3. Puertos.
4. Procesos sospechosos.
5. Malware en archivos.
6. Persistencia.
7. Cuentas.
8. Configuración (estilo CIS).
9. Permisos y secretos.
10. Parches y fin de soporte.

## 4. Reportes

Cada análisis crea `server-analytic-out/<host>-<fecha>/`. Todos los archivos tienen permisos
`0600` (solo los lee quien ejecutó el análisis).

| Archivo | Para qué |
|---------|----------|
| `report.html` | Abrir en el navegador: plan de acción priorizado con filtros (sin recursos externos) |
| `report.md` | Pegar en tickets |
| `report.json` | Datos estructurados (esquema versionado), para la consolidación de flota |
| `findings.ndjson` | Eventos en vivo, guardados con fsync (sobreviven a una interrupción) |
| `sbom.cdx.json` | Inventario de software (CycloneDX 1.6) |

Los secretos encontrados se muestran solo como tipo, línea, 4 caracteres y longitud. Nunca se
muestra su valor.

## 5. Corregir: modo guiado y comparación

```bash
sudo ./server-analytic guide      # un hallazgo a la vez: riesgo, pasos, verificación
sudo ./server-analytic diff       # resueltos / pendientes / nuevos frente al análisis anterior
```

En el modo guiado, las teclas son:

| Tecla | Acción |
|-------|--------|
| `→` / `n` | Siguiente |
| `←` / `p` | Anterior |
| `r` | Marcar como revisado |
| `c` | Copiar los comandos al portapapeles (**no se ejecutan**) |
| `f` | Filtrar por severidad |
| `q` | Salir |

Después de corregir, vuelva a ejecutar `scan`. El resumen y el reporte muestran qué quedó
resuelto.

### Consola de análisis (spec 008)

La consola abre en el navegador de **este equipo** una vista con filtros, gráficas, tablas y la
comprobación en vivo de cada hallazgo. Se ejecuta **sin sudo**. Pide sudo solo para leer los
reportes, que son `0600` de root:

```bash
./run.sh console                         # paquete (Windows: run.bat console)
bin/server-analytic console --output-dir server-analytic-out   # desde el repositorio (o make console)
```

**Seguridad:**

- Solo escucha en `127.0.0.1` y no se puede configurar otra interfaz.
- El navegador se abre sin token. La página pide el **código de emparejamiento** que aparece
  solo en la terminal. También sirve la URL `…/auth?t=…` que se imprime allí.
- El código y la URL valen una sola vez. Cinco códigos incorrectos cierran la consola.
- Se cierra con Ctrl+C, tras 30 minutos sin uso (`--idle`) o si la página se cerró.
- Cada acción queda en `data/console/actions.ndjson`.
- Para deshabilitarla, cree un archivo `no-console` en `/etc/server-analytic/` o junto a
  `run.sh`. Con `no-console-ai` se deshabilita solo la IA.

**Qué permite:**

| Función | Detalle |
|---|---|
| Explorar | Filtros combinables (severidad, área, texto, ruta, paquete, estado, confianza del malware, solución, explotación conocida, archivos de prueba). Tabla ordenable con columnas a elegir. Gráficas que filtran al pulsarlas. Exportar a CSV y JSON. Comparar con un análisis anterior |
| Comprobar ahora | Lee en vivo, sin cambiar nada: el archivo y su hash, el paquete dueño y si el archivo está modificado, la firma (macOS y Windows), los **procesos reales** con su cadena de padres, CPU y memoria, sus conexiones y la persistencia. Muestra lo que cambió desde el análisis y lo que no pudo ver por falta de privilegios |
| Señales y sugerencia | Por qué se marcó, las señales a favor y en contra, y una sugerencia ("Confirmado", "Probable falso positivo" o "Sin decidir") calculada con reglas fijas |
| Marcar | "Falso positivo" o "Aceptado", con motivo obligatorio. En el análisis siguiente el hallazgo sale en Info y fuera del plan. Si el archivo cambia, la marca deja de valer. Se puede deshacer |
| Actuar en el equipo | "Abrir carpeta", "Abrir terminal aquí" (su shell en la carpeta, con el comando a la vista: **nada se escribe ni se ejecuta solo**), "Copiar comando" y "Resolver paso a paso". Solo con reportes de este mismo equipo |
| Flota | Cargue los `report.json` de varios servidores: mismos totales que `fleet`, solo como datos |
| IA (opcional) | Chat sobre el análisis, un hallazgo o una solución |

**IA opcional (vLLM u otro servidor compatible con OpenAI):**

```bash
bin/server-analytic console --config-template > ~/.config/server-analytic/console.yaml
# edite ai.provider y la base-url de su servidor (macOS: ~/Library/Application Support/server-analytic/;
# Windows: %APPDATA%\server-analytic\; o --config / SA_CONSOLE_CONFIG)
```

- Sin `ai.provider`, el chat no aparece y no hay ninguna conexión.
- Un servidor fuera de su red (ni local ni privado) exige `allow-remote: true` y muestra un
  aviso permanente.
- La clave de API va en una variable de entorno (`api-key-env`), nunca en el YAML.
- Antes de enviar se enmascaran los secretos, y "Datos enviados" muestra exactamente lo enviado.
- Los comandos que propone la IA aparecen como "sugerido por la IA, no verificado" y solo se
  pueden copiar.
- La herramienta no inicia ni administra el servidor de IA.

En una terminal también se puede comprobar un hallazgo:
`sudo server-analytic inspect <huella> [--json]`.

**Windows:** no hay `sudo`. Ejecute la consola sin elevar, con cobertura reducida, o desde una
terminal elevada, sabiendo que la consola también queda elevada.

## 6. Flota (varios servidores)

Recoja los `report.json` de cada servidor (por ejemplo, una carpeta por ronda) en un equipo de
administración y ejecute:

```bash
./server-analytic fleet ./reportes --output ./flota
```

`fleet.html` muestra:

- el ranking de servidores por riesgo;
- las vulnerabilidades presentes en más equipos;
- el avance entre rondas (nuevos, pendientes y resueltos);
- los reportes rechazados (corruptos o de otra versión), con su motivo.

## 7. Códigos de salida (para automatizar)

| Código | Significado |
|--------|-------------|
| 0 | Sin hallazgos o solo Info |
| 1 | Máximo Baja |
| 2 | Máximo Media |
| 3 | Máximo Alta |
| 4 | Máximo Crítica |
| 10 | Error de uso |
| 11 | Error de ejecución |
| 12 | Ya hay otro análisis en curso en ese directorio |
| 13 | Base de vulnerabilidades inválida o ausente (`db import` o `scan --require-db`) |

Ejemplo de cron semanal:

```cron
0 3 * * 1 root /opt/sa/server-analytic scan --plain --output-dir /var/lib/sa/reportes
```

## 8. Binario legacy

El binario `server-analytic-legacy` está pensado para sistemas viejos. Se compila con Go 1.20,
que **ya no recibe parches de seguridad**, y en cada ejecución muestra esa advertencia.

- **Cubre:** paquetes (dpkg/rpm), puertos, procesos, cuentas, persistencia básica, SUID y fin de
  soporte.
- **No cubre:** dependencias de aplicaciones, malware, hardening, modo guiado ni TUI.
- Su `report.json` usa el mismo esquema, así que se consolida con `fleet`.

Úselo solo donde el binario principal no corre. Lo prioritario en esos equipos es **migrar**: el
reporte los marca como fuera de soporte (Crítico).

## 9. Actualizar la base de vulnerabilidades

La base se construye en una **estación con internet**, nunca en los servidores:

```bash
server-analytic-db keygen --out keys/sa-db          # una sola vez; compile el escáner con esta llave pública
server-analytic-db build --out latest.sadb --key keys/sa-db.key
```

El resultado se copia a los servidores y se importa con `db import`. Para bases más chicas, por
ejemplo solo Ubuntu, use `--sources osv:Ubuntu,kev,epss,eol`.
