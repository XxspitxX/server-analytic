<!--
Sync Impact Report
==================
Version change: 2.3.0 → 3.0.0 (MAJOR). Se redefinen reglas del Principio I, que es NO
NEGOCIABLE: "NO DEBE abrir puertos de escucha" y "ninguna conexión saliente" pasan a tener
excepciones acotadas. También cambia "no enviar datos a ningún destino" del Principio VII. El
análisis, los reportes, `fix` y Apply no cambian.
Motivo: spec 008 (consola de análisis interactiva con IA local). El responsable pidió "Enmienda
con lo nuevo" (2026-11-24), tras elegir: consola web local, IA local por defecto con remoto
opt-in, y abrir la terminal propia sin escribir en ella.

Principios modificados:
  - I. Ejecución 100 % Local, Cero Conexiones Remotas:
    - excepción de puerto para la consola de análisis local;
    - excepción de conexión saliente para el proveedor de IA configurado;
    - nuevas subsecciones "Consola de análisis local" (10 salvaguardas) e "IA opcional";
    - justificación de seguridad de la enmienda.
  - III. Solo Lectura por Defecto:
    - la consola entra en la lista de modos de solo lectura;
    - S4 prohíbe también las respuestas de IA como fuente de comandos;
    - el flavor legacy excluye la consola y la IA.
  - IV. Hallazgos con Guía de Remediación Accionable:
    - nueva subsección "Marcas del operador" (falso positivo o aceptado): pasa a Info y sale
      del plan, y la marca caduca si el archivo cambia;
    - la sesión paso a paso también se inicia desde la consola.
  - VII. Seguridad de la Propia Herramienta:
    - excepción de envío de datos al proveedor de IA;
    - pruebas de seguridad obligatorias de la consola y la IA.
Secciones modificadas:
  - Restricciones › Idioma: la consola, en español.
  - Flujo de Desarrollo › Revisión: incluye las salvaguardas de la consola.
  - Flujo de Desarrollo › nueva puerta "Pruebas de red".
Secciones añadidas: ninguna sección de primer nivel (las subsecciones están arriba).
Secciones eliminadas: ninguna.

Artefactos alineados:
  ✅ specs/008-analysis-console/spec.md (la redactó con estas salvaguardas).
  ✅ .specify/templates/*: leen la constitución en tiempo de ejecución, sin cambios.
  ⚠ tests/nonet/imports_test.go y docs/ARQUITECTURA.md (fila "I. Sin red"): hoy exigen que el
    binario no importe net/http. El plan de la 008 debe decidir cómo aislar la consola, por
    ejemplo con un paquete excluido del grafo de análisis o un binario aparte, y actualizar la
    prueba sin debilitar la garantía de que el análisis no tiene red.
  ⚠ README.md (líneas 4 y 33: "sin ninguna conexión de red"): sigue siendo cierto para el
    análisis. Hay que precisarlo cuando se implemente la consola.
TODOs pendientes: ninguno.

--- Historial ---
3.0.0: consola de análisis local (loopback, token, temporal), IA opcional en YAML y marcas del
       operador (spec 008).
2.3.0: la corrección sale del menú make (acción manual: fix, --steps, enlace "Resolver").
2.2.1: idioma; navegación y prompts de los flujos interactivos de corrección en inglés.
2.2.0: "Resolución guiada paso a paso" (IV) y "Modo paso a paso" de Apply (III).
2.1.1: forma exacta del enlace con ?host=<host_id>.
2.1.0: enlace "Resolver" registrado (Principio I) e "Integraciones de escritorio" (III).
2.0.0: se redefine el Principio III (modo Apply opcional con 10 salvaguardas; HTML estático
       con botones que copian el comando; plan de soluciones agrupadas en IV).
1.2.0: se amplía la excepción legacy con la aceptación "alcanzable, no explotable".
1.1.0: se agrega la "Excepción del flavor legacy".
1.0.0: primera ratificación.
-->

# Server Analytic Constitution

## Core Principles

### I. Ejecución 100 % Local, Cero Conexiones Remotas (NO NEGOCIABLE)

La herramienta se ejecuta directamente en cada servidor que analiza. Nunca se conecta a otros
equipos ni permite que otros equipos se conecten a ella.

- La herramienta NO DEBE abrir puertos de escucha, servicios, agentes ni daemons. Hay una única
  excepción: la consola de análisis local ("Consola de análisis local", más abajo), que escucha
  solo en loopback, mientras el operador la tiene abierta.
- NO DEBE usar ni pedir SSH, WinRM, RDP, llaves públicas o privadas, credenciales remotas ni
  ningún canal de administración remota.
- Por defecto NO DEBE hacer ninguna conexión de red saliente. Hay solo dos excepciones, y ambas
  requieren una acción explícita del operador:
  - Actualizar la base de datos de vulnerabilidades, con un flag explícito de opt-in (por
    ejemplo `--online-update`). También puede hacerse sin red, con un paquete de base de datos
    offline que el operador copia a mano.
  - Consultar al proveedor de IA que el operador configura en YAML, solo desde la consola de
    análisis ("IA opcional", más abajo).
- El análisis, los reportes, la consolidación de flota, `fix` y Apply NO DEBEN abrir puertos ni
  conectarse a la IA. Las excepciones anteriores no los alcanzan.
- El escaneo de puertos se limita al propio host (interfaces locales y loopback). Escanear
  terceros está prohibido.
- Los reportes se escriben solo en disco local. El operador los recoge y consolida por su propio
  canal.
- Los reportes HTML DEBEN ser estáticos y autocontenidos: no hay servicios locales ni puertos
  para atenderlos. Un botón del reporte solo puede hacer una de estas dos cosas:
  - copiar o mostrar un comando, que el operador ejecuta en la terminal;
  - abrir el enlace propio de la herramienta `server-analytic://fix/<FIX-ID>?host=<host_id>`,
    si el operador lo registró en ese equipo (Principio III, "Integraciones de escritorio").
    Abre una terminal con la vista previa de esa solución y nunca aplica nada por sí solo.

  La herramienta DEBE aceptar solo enlaces con esa forma exacta (`FIX-` + 6 hexadecimales en
  mayúsculas, y `host` = el identificador de host del reporte, 64 hexadecimales en
  minúsculas) y rechazar cualquier otro sin abrir nada. El ID DEBE pasarse como argumento
  validado, nunca dentro de una línea de shell. Si `host` no coincide con el equipo donde se
  pulsa, DEBE negarse a abrir la solución y mostrar el comando para el equipo correcto.
- El modo Apply (Principio III) no abre conexiones por sí mismo. Si una solución usa el gestor
  de paquetes del sistema (apt, dnf, winget, brew…), la conexión a los repositorios
  configurados en el servidor es una acción del sistema operativo pedida por el operador, no
  una conexión de la herramienta.

**Consola de análisis local** (desde 3.0.0). La herramienta PUEDE ofrecer una consola web para
explorar, comprobar y resolver hallazgos, solo si se cumplen TODAS estas salvaguardas:

1. **Inicio explícito.** Solo se inicia con un comando del operador en una terminal interactiva.
   El análisis, las tareas programadas, los reportes y el enlace "Resolver" NUNCA la inician.
2. **Solo loopback.** Escucha solo en 127.0.0.1 o ::1, y NO DEBE poder configurarse para
   escuchar en otra interfaz. El acceso remoto a la consola (túneles, otras interfaces, varios
   usuarios) no forma parte de la herramienta.
3. **Token por sesión.** Cada inicio genera un token aleatorio, que solo se muestra a quien la
   inició. DEBE rechazar sin devolver datos:
   - toda petición sin el token válido;
   - toda petición cuyo `Host` u `Origin` no sea de loopback (rebinding de DNS);
   - todo acceso desde páginas de otros orígenes.
4. **Temporal.** Se detiene con Ctrl+C y tras un tiempo de inactividad configurable. Al
   detenerse, no deja procesos en segundo plano.
5. **Desactivable.** Una opción de la herramienta y una política del servidor DEBEN poder
   deshabilitarla, igual que Apply (S10).
6. **No modifica el sistema analizado.** Solo puede:
   - leer el estado del equipo;
   - escribir en el directorio propio de la herramienta: marcas del operador (Principio IV),
     registro y preferencias;
   - abrir el explorador de archivos y la terminal del usuario actual.
7. **No corrige.** NUNCA aplica soluciones ni escribe, inyecta o ejecuta comandos en la terminal
   que abre. Corregir siempre pasa por la terminal (`fix`, Apply, sesión paso a paso), con todas
   las salvaguardas del Principio III.
8. **Acciones locales solo en el equipo del reporte.** Comprobar en vivo, abrir una carpeta,
   abrir una terminal o iniciar la sesión guiada exige que el identificador de host del reporte
   sea el del equipo actual. Si no lo es, solo se ofrece copiar el comando. Las rutas y los IDs
   se pasan como argumentos validados, nunca dentro de una línea de shell.
9. **Auditable.** Cada acción que sale del navegador DEBE quedar en el registro de la
   herramienta (S8). Esto incluye abrir una carpeta o una terminal, iniciar la sesión guiada,
   marcar o desmarcar un hallazgo y consultar a la IA. De la consulta se registran el proveedor
   y el tamaño, no el contenido.
10. **Autocontenida.** Todo lo que carga el navegador sale de la propia herramienta, sin
    recursos externos. Los datos del sistema analizado se muestran siempre como texto, nunca
    como HTML o script.

**IA opcional** (desde 3.0.0). La consola PUEDE consultar a un servidor de IA compatible con
OpenAI (vLLM, llama.cpp, Ollama…), con estas reglas:

- **Apagada por defecto.** Está desactivada hasta que el operador configura un proveedor en el
  archivo YAML de la herramienta. Sin proveedor, no hay ninguna conexión, y la consola funciona
  completa con explicaciones de reglas fijas.
- **Solo desde la consola.** El análisis, los reportes, `fix` y Apply NUNCA consultan la IA.
- **Remoto solo con permiso.** Un proveedor fuera de loopback o de redes privadas exige el
  permiso explícito `allow-remote: true` en el YAML. Mientras se use, la consola muestra un aviso
  visible de que los datos salen del equipo y hacia dónde van.
- **Secretos enmascarados.** Antes de enviar, la consola enmascara los secretos con las mismas
  reglas del reporte (Principio VII). El operador DEBE poder ver exactamente qué se envió.
- **La IA aconseja, no actúa.** Sus respuestas son datos. NUNCA se ejecutan, ni se convierten en
  soluciones o plantillas de Apply, ni se escriben en una terminal, ni cambian marcas o
  veredictos. Los comandos que proponga se muestran como "sugerido por la IA, no verificado" y
  solo pueden copiarse.
- **Datos separados de instrucciones.** Los datos del sistema analizado se envían marcados como
  datos, porque pueden contener texto controlado por un atacante (inyección de prompt).
- **Fuera de los reportes.** La herramienta no inicia ni administra el servidor de IA, y las
  respuestas no se guardan en los reportes.

**Razón**: compartir llaves y abrir sesiones remotas en 200 servidores crea justo la superficie
de ataque que la herramienta busca eliminar. Ejecutar localmente elimina ese riesgo.
Justificación de seguridad de la enmienda 3.0.0 (exigida por Governance):

- La consola no es alcanzable desde otro equipo (solo loopback), ni desde otro usuario u otra
  página del mismo equipo (token y control de origen).
- Solo existe mientras el operador la usa, y no puede cambiar el sistema ni aplicar soluciones.
- La IA es opt-in, local por defecto y con secretos enmascarados, y su salida nunca se ejecuta.
- El análisis sigue 100 % sin red y de solo lectura en los 200 servidores.

### II. Binario Único Multiplataforma en Go

- El código se escribe en Go (la última versión estable soportada) y se compila como un único
  binario estático (`CGO_ENABLED=0`) que no necesita runtime, intérprete ni dependencias
  instaladas en el servidor.
- Plataformas objetivo, en orden de prioridad: Linux (amd64, arm64; familias Debian/Ubuntu,
  RHEL/CentOS/Rocky/Alma, SUSE, Alpine, Amazon Linux), Windows Server/Desktop (amd64, arm64),
  macOS (amd64, arm64) y ChromeOS a través de su entorno Linux (Crostini). Si se requieren BSD,
  se agregan como plataforma adicional.
- El código específico de cada sistema operativo DEBE aislarse con build tags
  (`_linux.go`, `_windows.go`, `_darwin.go`) detrás de interfaces comunes.
- Cuando un detector no aplica o no está soportado en la plataforma actual, DEBE reportarse
  como "no evaluado" con su motivo. Nunca DEBE fallar en silencio ni abortar el análisis.
- Si se ejecuta sin privilegios de root/administrador, el análisis DEBE seguir y el reporte DEBE
  indicar con exactitud qué cobertura se perdió por falta de privilegios.

**Razón**: con 200 servidores heterogéneos, copiar un solo archivo y ejecutarlo es la única
distribución que escala sin preparar cada máquina.

### III. Solo Lectura por Defecto; Corrección Solo con Consentimiento Explícito (NO NEGOCIABLE)

**Análisis (siempre de solo lectura).** El análisis, los reportes, la consolidación de flota, el
modo guiado, el plan de soluciones y la consola de análisis (Principio I) NO DEBEN modificar el
sistema analizado: ni paquetes, ni configuración, ni servicios, ni firewall, ni archivos ajenos
al directorio propio de la herramienta. La comprobación en vivo de la consola solo lee el estado
del equipo.

- NO DEBE explotar vulnerabilidades, ejecutar payloads ni hacer pruebas destructivas. La
  detección se basa en inventario, versiones, configuración y evidencia observable.
- DEBE ser segura en producción: prioridad baja de CPU/IO (nice/ionice o su equivalente),
  límites de concurrencia configurables y timeouts en cada detector.

**Remediación: dos modos.** La guía es el modo por defecto: muestra los pasos y los comandos, y
no ejecuta nada. El modo **Apply** permite que la herramienta aplique una solución en el mismo
servidor, solo si se cumplen TODAS estas salvaguardas:

1. **Operador presente.** Apply solo se inicia por una acción explícita del operador, en una
   terminal interactiva. NO DEBE ejecutarse desde tareas programadas, sin terminal ni como
   efecto del análisis.
2. **Una solución a la vez.** NO DEBE existir "aplicar todas" ni ningún modo en bloque o
   automático.
3. **Vista previa y confirmación escrita.** Antes de ejecutar, DEBE mostrar la lista exacta de
   comandos y exigir una confirmación escrita, no una tecla por defecto. Cancelar no ejecuta
   nada.
4. **Solo plantillas embebidas.** Los comandos DEBEN provenir de las plantillas de remediación
   versionadas dentro del binario firmado. NUNCA del reporte, de la base de vulnerabilidades, de
   la entrada del operador, de datos descargados ni de respuestas de una IA.
5. **Sin inyección.** Los parámetros (nombre de paquete, versión, ruta, puerto) DEBEN
   validarse contra el inventario del análisis y una lista estricta de caracteres. Se pasan
   como argumentos separados, nunca interpolados en una línea de shell, porque los nombres y
   rutas del sistema analizado pueden estar controlados por un atacante.
6. **Se detiene ante el primer error.** Si un paso falla, no se ejecutan los siguientes y se
   muestra el error.
7. **Verificación y re-análisis.** Al terminar, DEBE ejecutar el comando de verificación de la
   solución y volver a analizar las áreas afectadas, para informar qué hallazgos quedaron
   resueltos.
8. **Registro auditable.** Cada intento (aplicado, fallido o cancelado) DEBE registrarse en el
   directorio de la herramienta, con permisos restrictivos y solo agregando entradas. El
   registro incluye quién, cuándo, qué solución, los comandos, los códigos de salida y el
   resultado de la verificación.
9. **Reversible cuando sea posible.** Los archivos marcados como malware DEBEN moverse a
   cuarentena dentro del directorio de la herramienta, no borrarse. Detener servicios, cerrar
   puertos o eliminar componentes DEBE mostrar una advertencia adicional de impacto.
10. **Desactivable.** Apply DEBE poder deshabilitarse con una opción de la herramienta y con una
    política del servidor. Deshabilitado, solo queda la guía.

El flavor legacy NO DEBE incluir el modo Apply, la consola de análisis ni la IA.

**Modo paso a paso.** Apply PUEDE ejecutarse un paso a la vez (Principio IV, "Resolución guiada
paso a paso"). Además de las salvaguardas 1 a 10:

- La sesión empieza con la confirmación escrita del ID de la solución (S3). Cada paso que
  ejecute la herramienta exige, además, una confirmación explícita propia: una tecla distinta
  de Enter, nunca un valor por defecto.
- La herramienta solo ejecuta los pasos respaldados por acciones tipadas embebidas (S4 y S5).
  Los comandos de texto de las plantillas de guía son líneas de shell con datos del sistema
  analizado interpolados, y por eso la herramienta NUNCA los ejecuta.
- Para esos pasos, la herramienta PUEDE abrir la shell interactiva del propio operador, con el
  comando a la vista. El operador lo escribe o lo pega y lo ejecuta. La herramienta NO DEBE
  escribir, inyectar ni ejecutar nada en esa shell. Al salir de ella, la sesión continúa y el
  paso queda registrado como "hecho a mano".
- Cada paso (ejecutado, hecho a mano, saltado o fallido) DEBE quedar en el registro de acciones
  (S8).
- Si un paso falla, la sesión se detiene (S6) hasta que el operador decida reintentar, saltar o
  detener. Nunca continúa sola.

**Integraciones de escritorio.** Registrar el enlace `server-analytic://fix/<FIX-ID>?host=<host_id>` (o
cualquier integración futura con el escritorio) modifica la configuración del usuario, por eso:

- DEBE hacerse solo con un comando explícito del operador. El análisis, los reportes y el
  modo guiado nunca registran nada.
- DEBE afectar solo al usuario actual (su configuración de escritorio), nunca la configuración
  global del sistema.
- DEBE informar qué archivos crea, y DEBE poder quitarse con otro comando que borra exactamente
  esos archivos.
- Recibir el enlace NUNCA aplica una solución: solo abre en una terminal la vista de esa
  solución del último análisis. Si es aplicable, Apply sigue exigiendo todas sus salvaguardas,
  incluida la confirmación escrita. Si el reporte pertenece a otro equipo (otro identificador
  de host), DEBE negarse a aplicar.

**Razón**: una herramienta de seguridad que puede tumbar o alterar un servidor productivo
genera más riesgo del que resuelve si actúa sola. La corrección desde la herramienta ahorra
horas en 200 servidores, pero solo es aceptable si cada cambio lo decide una persona, sabiendo
exactamente qué se ejecutará, y queda constancia. Justificación de seguridad de la enmienda
2.0.0 (exigida por Governance): las salvaguardas 4 y 5 impiden que datos del sistema analizado
o del reporte se conviertan en comandos; 1 y 2 impiden la ejecución masiva o desatendida; 8
deja auditoría.

### IV. Hallazgos con Guía de Remediación Accionable

Cada hallazgo DEBE incluir:

- Identificador estable, título y categoría.
- Severidad (Crítica/Alta/Media/Baja/Info) y, cuando exista, puntuación CVSS e indicador de
  explotación conocida (por ejemplo CISA KEV o EPSS si la base de datos lo incluye).
- Evidencia concreta: paquete y versión, puerto y proceso, ruta, línea de configuración, PID.
- Explicación del riesgo en lenguaje claro.
- Pasos de remediación ordenados y específicos para el sistema operativo y la distribución
  detectados (comandos exactos cuando sea posible).
- Un comando o procedimiento para verificar que la corrección funcionó.
- Referencias: CVE/GHSA, control CIS, documentación del proveedor.

Además, el reporte DEBE producir un **plan de acción priorizado**: qué hacer primero, por
severidad, explotabilidad y exposición (por ejemplo un servicio vulnerable escuchando en
0.0.0.0 va antes que un paquete vulnerable sin uso).

Los hallazgos que se corrigen con la misma acción (actualizar el mismo paquete o la misma
dependencia, reinstalar o eliminar el mismo componente, corregir el mismo archivo, cerrar el
mismo puerto) DEBEN presentarse como **una sola solución**, que indique cuántos hallazgos
resuelve y con qué severidad. Para actualizaciones, la versión indicada DEBE ser la mínima que
corrige todos los hallazgos agrupados. Ningún hallazgo de severidad Media o superior puede
quedar fuera del plan, salvo por una marca del operador.

**Marcas del operador** (desde 3.0.0). El operador PUEDE marcar un hallazgo como "Falso
positivo" o "Aceptado" desde la consola de análisis, con estas reglas:

- El motivo es obligatorio.
- La marca se guarda solo en el directorio de la herramienta de ese equipo, con permisos
  restrictivos y con quién y cuándo. Queda en el registro y se puede deshacer.
- En los análisis siguientes, el hallazgo marcado DEBE seguir visible, con su marca, su motivo y
  su severidad original. Pasa a Info y sale del plan.
- La marca se identifica por la huella del hallazgo y, en los archivos, por su hash. Si el
  archivo cambia, la marca DEBE dejar de valer y el hallazgo vuelve con su severidad original.
- Las marcas son por equipo. NUNCA las pone la herramienta sola, la IA ni un reporte de otro
  equipo.

**Resolución guiada paso a paso.** Toda solución del plan, aplicable o solo guía, DEBE poder
resolverse desde una sesión de terminal que lleve al operador un paso a la vez:

- Para cada paso DEBE mostrar qué hace, por qué hace falta y el comando exacto para el sistema
  detectado.
- DEBE ofrecer, según el paso: ejecutarlo (solo si la herramienta puede aplicarlo, Principio
  III), hacerlo a mano (copiar el comando o abrir la shell del operador), saltarlo o detener
  la sesión.
- DEBE mostrar el progreso ("paso 2 de 4") y, al terminar, ejecutar la verificación de la
  solución y volver a analizar lo afectado, indicando qué quedó resuelto.
- La sesión DEBE poder iniciarse desde el plan de soluciones (`fix`), con `fix <ID> --steps`,
  desde el enlace "Resolver" del reporte y desde la consola de análisis (que abre la terminal
  del operador con `fix <ID> --steps`). La corrección es una acción manual del operador: el
  menú `make` NO la ofrece.

**Razón**: un listado de CVEs sin pasos concretos no resuelve nada. El valor está en decirle al
operador qué hacer, en qué orden y cómo comprobar que quedó resuelto.

### V. Análisis Exhaustivo Basado en Estándares

El análisis DEBE cubrir, como mínimo, estos dominios. Cada uno es un módulo detector
independiente:

1. **Vulnerabilidades de paquetes del sistema** (dpkg, rpm, apk, Windows Update/KB, Homebrew,
   etc.) cruzadas con bases de datos reconocidas (OSV, NVD, avisos de cada distribución).
2. **Dependencias de aplicaciones**: lockfiles y binarios de ecosistemas comunes (Go, npm,
   Python, Java, Ruby, PHP, .NET, Rust), con generación de SBOM (CycloneDX o SPDX).
3. **Puertos y servicios expuestos**: sockets en escucha, el proceso dueño de cada uno, la
   interfaz de enlace y si está expuesto fuera de loopback.
4. **Procesos y programas sospechosos**: binarios sin paquete dueño, ejecutados desde rutas
   temporales o borradas, nombres engañosos, consumo anómalo, firmas o hashes contra IOCs
   conocidos.
5. **Persistencia**: cron/systemd timers, servicios, tareas programadas, Run keys, LaunchAgents
   y LaunchDaemons, módulos de kernel.
6. **Cuentas y privilegios**: usuarios con UID 0 o administradores, sudoers, cuentas sin
   contraseña, llaves SSH autorizadas, políticas de contraseña.
7. **Hardening y configuración**: controles CIS Benchmarks aplicables (SSH, firewall, auditoría,
   kernel/sysctl, SMB/RDP en Windows, SIP/Gatekeeper en macOS).
8. **Sistema de archivos**: SUID/SGID, archivos world-writable, permisos de archivos sensibles,
   secretos expuestos en texto plano.
9. **Nivel de parches**: versión de kernel o SO, fin de soporte (EOL), reinicio pendiente.

Siempre que sea viable, la herramienta DEBE apoyarse en librerías y bases de datos
consolidadas del ecosistema de seguridad (por ejemplo los formatos y datos de OSV, el
catálogo de Syft/Grype o Trivy, los benchmarks de CIS) en vez de reinventarlas. La integración
DEBE preferir librerías Go embebidas. Las herramientas externas son solo complementos
opcionales que se detectan en tiempo de ejecución, y la herramienta DEBE funcionar completa sin
ellas.

**Razón**: un servidor es tan seguro como su punto más débil. Cubrir solo CVEs de paquetes deja
fuera puertos, procesos y configuraciones que suelen ser la vía de entrada real.

### VI. Reportes Estructurados y Consolidables Offline

- Cada ejecución DEBE generar un reporte JSON con un esquema versionado y documentado.
- DEBE ofrecer además una salida legible para humanos: resumen en terminal y reporte
  HTML o Markdown autocontenido, sin recursos externos.
- Cada reporte DEBE incluir un identificador de host estable, hostname, SO y versión,
  arquitectura, fecha, versión de la herramienta, versión de la base de datos de
  vulnerabilidades y nivel de privilegios usado.
- La herramienta DEBE incluir un comando para consolidar N reportes JSON (recogidos de
  forma manual) en una vista agregada de flota, sin red.
- El código de salida DEBE reflejar la severidad máxima encontrada, para poder automatizar
  la herramienta localmente (cron o tareas programadas).

**Razón**: con 200 servidores, el operador necesita comparar, priorizar y seguir el avance a
nivel flota sin abrir conexiones entre equipos.

### VII. Seguridad de la Propia Herramienta

- Mínimas dependencias de terceros. Cada dependencia nueva DEBE justificarse.
- `govulncheck` y análisis estático (`go vet`, `staticcheck` o `golangci-lint`, `gosec`) DEBEN
  pasar sin hallazgos de severidad alta antes de cada release.
- Los releases DEBEN ser reproducibles e incluir checksums SHA-256, firma (por ejemplo
  cosign o minisign) y el SBOM de la propia herramienta.
- Los reportes DEBEN redactar los secretos detectados (mostrar solo la ruta, el tipo y un
  fragmento enmascarado) y escribirse con permisos restrictivos (0600 o la ACL equivalente).
- La herramienta NO DEBE escribir telemetría ni enviar datos a ningún destino. Hay una única
  excepción: el proveedor de IA que el operador configura, con los secretos enmascarados
  (Principio I, "IA opcional").
- La consola de análisis y la integración con IA son superficie de ataque. Antes de cada
  release DEBEN pasar pruebas de:
  - token y control de origen (incluido el rebinding de DNS);
  - escape de los datos del sistema analizado en la página;
  - inyección en rutas e IDs al abrir una carpeta o una terminal;
  - enmascarado de secretos antes de enviarlos a la IA;
  - inyección de prompt sin efectos (la IA no puede ejecutar ni marcar nada).
- Las plantillas de remediación habilitadas para Apply son código de seguridad: cada una DEBE
  pasar revisión de código, pruebas de inyección (nombres y rutas maliciosos) y una prueba de
  aplicación y verificación en contenedor para cada familia de sistema que declara soportar.
  Una plantilla sin esas pruebas solo puede usarse como guía.

**Excepción del flavor legacy** (desde 1.1.0): el binario `legacy` existe solo para analizar
sistemas que ningún toolchain Go con soporte puede ejecutar (Windows < 10 / Server 2016,
kernel Linux < 3.2, macOS < 13). Su toolchain no tiene parches de seguridad, por lo que la
regla "govulncheck sin hallazgos altos" se reemplaza, **solo para ese flavor**, por esta:

- `govulncheck` DEBE ejecutarse igual sobre el módulo legacy en cada release, y su salida
  completa DEBE quedar en un informe de revisión versionado (`legacy/SECURITY-TRIAGE.md`).
  En ese informe, el responsable del proyecto clasifica cada hallazgo como *alcanzable* o
  *no alcanzable* y lo firma con nombre y fecha.
- Un hallazgo que govulncheck marque como **alcanzable** desde el código legacy (traza de
  llamada presente) DEBE bloquear el release de los binarios legacy, **salvo** que el
  responsable del proyecto lo acepte (desde 1.2.0) como **"alcanzable, no explotable"**
  cumpliendo TODAS estas condiciones, registradas en `legacy/SECURITY-TRIAGE.md`:
  1. No existe una versión corregida utilizable con el toolchain legacy (ni del símbolo de
     la librería estándar ni de la dependencia afectada).
  2. Hay un análisis técnico escrito de por qué no es explotable en el contexto legacy (por
     ejemplo: plataforma no afectada, entrada no controlable por un atacante o validada
     criptográficamente antes de llegar al símbolo).
  3. Hay una mitigación compensatoria documentada.
  4. El hallazgo no figura en el catálogo CISA KEV (explotación activa conocida).
  5. El hallazgo NO afecta la verificación de firma de la base, el aislamiento de red
     (Principio I) ni la restricción de escritura (Principio III); en esos casos no hay
     aceptación posible.
  6. La aceptación se revalida en cada release: si cambia la traza de llamada, aparece una
     corrección utilizable o el `go.sum` legacy cambia después de la firma, la aceptación
     caduca y el release vuelve a bloquearse.

  Los hallazgos solo de módulo o paquete (no alcanzables) se documentan y no bloquean.
- El análisis estático (`go vet`, `staticcheck`, `gosec`) y las verificaciones de los
  Principios I y III (sin red, escrituras solo en el directorio propio, lista cerrada de
  comandos de solo lectura) aplican al flavor legacy **sin excepción**.
- Firma, checksums y SBOM de los binarios legacy son obligatorios, igual que los del flavor
  main.
- Cada ejecución legacy DEBE mostrar en pantalla y registrar en su reporte la advertencia
  "toolchain sin soporte de seguridad: use este binario solo en sistemas que no puedan
  ejecutar el flavor main".
- La excepción DEBE revisarse en cada enmendamiento MAJOR y retirarse cuando la flota ya no
  tenga sistemas por debajo de los mínimos del flavor main.

**Razón**: una herramienta que se ejecuta con privilegios en 200 servidores es un objetivo
atractivo de cadena de suministro y debe cumplir el estándar que exige a otros. La excepción
legacy se declara abiertamente, y la aceptación de un hallazgo alcanzable exige un análisis
firmado y revalidado en cada release, para que el riesgo aceptado sea visible, acotado y
auditable.

### VIII. Operación Simple mediante Menú Make

- El repositorio DEBE incluir un `Makefile` cuyo objetivo por defecto (`make`) muestre un
  menú interactivo numerado con las acciones principales.
- Los objetivos individuales DEBEN poder invocarse sin menú (`make build`,
  `make build-all`, `make test`, `make lint`, `make vuln-check`, `make scan`, `make report`,
  `make release`, `make clean`) para uso no interactivo.
- `make build-all` DEBE generar binarios para todas las plataformas objetivo del Principio II.
- La CLI del binario DEBE ser autoexplicativa (`--help` por subcomando) y ofrecer un modo
  guiado que lleve al operador paso a paso por el análisis y la remediación.

**Razón**: el equipo debe poder construir, validar y usar la herramienta sin memorizar comandos
ni flags.

## Restricciones Técnicas y de Seguridad

- **Lenguaje**: Go estable vigente. Módulos Go con `go.sum` versionado. Única excepción: el
  flavor legacy, en las condiciones de la "Excepción del flavor legacy" del Principio VII.
- **Distribución**: un binario por SO/arquitectura. No requiere instalador. Opcionalmente,
  paquetes nativos (.deb, .rpm, .msi, .pkg) generados del mismo binario.
- **Base de datos de vulnerabilidades**: DEBE poder usarse totalmente offline. Su fecha de
  actualización DEBE mostrarse en cada reporte, con advertencia si tiene más de 7 días.
- **Rendimiento**: un análisis completo en un servidor típico (menos de 2 000 paquetes) DEBERÍA
  terminar en menos de 10 minutos sin superar el 1 CPU de uso sostenido por defecto.
- **Privacidad**: los reportes se quedan en el host hasta que el operador los mueve. No se
  incluye contenido de archivos de usuario más allá de la evidencia mínima necesaria.
- **Idioma**: los reportes, los hallazgos, las guías de remediación y los mensajes del binario
  DEBEN estar en español, con la arquitectura preparada para agregar más idiomas. Están en
  inglés, por decisión del responsable:
  - el menú `make` y los scripts e instrucciones del paquete de distribución (spec 002);
  - la navegación y los prompts de los flujos interactivos de corrección: la vista `fix`,
    Apply, la sesión paso a paso y la terminal que abre el enlace "Resolver". Esto incluye las
    teclas y su ayuda, los títulos de pantalla, las opciones, las confirmaciones (por ejemplo
    `Type FIX-XXXXXX to confirm`) y los mensajes propios del flujo: progreso y resultados
    (`Step 2 of 4`, `Cancelled: nothing was run.`, `Resolved X of Y findings`), advertencias
    de impacto y motivos por los que no se puede aplicar (specs 003, 004 y 005).

  El contenido que esos flujos muestran sigue en español: el título, la descripción y el
  riesgo de la solución y los pasos de la guía, que salen del reporte y de las plantillas.
  La consola de análisis (Principio I) muestra su contenido en español, como el reporte.
  También siguen en español los errores de la línea de comandos y la salida del análisis.

## Flujo de Desarrollo y Puertas de Calidad

- **Pruebas primero en detectores**: cada detector DEBE tener pruebas unitarias con fixtures
  (salidas reales de comandos, archivos de configuración y bases de datos de paquetes de muestra)
  escritas antes o junto con su implementación.
- **Matriz de CI multiplataforma**: compilación y pruebas en Linux, Windows y macOS para cada
  cambio. Pruebas de integración en contenedores de las principales distribuciones Linux.
- **Validación de esquema**: los reportes JSON generados en las pruebas DEBEN validarse contra el
  esquema versionado. Un cambio incompatible de esquema exige incrementar su versión MAJOR.
- **Revisión**: todo cambio pasa por revisión de código. La revisión DEBE verificar el
  cumplimiento de los Principios I y III de forma explícita:
  - sin red fuera de las excepciones del Principio I;
  - sin escritura en el sistema fuera del modo Apply;
  - en Apply, las 10 salvaguardas;
  - en la consola de análisis, sus 10 salvaguardas y las reglas de "IA opcional".
- **Pruebas de Apply**: el análisis DEBE seguir probándose como de solo lectura. Hay que
  verificar que un análisis completo no cambia el sistema, y que ninguna ruta de código
  ejecuta una plantilla de Apply sin la confirmación escrita.
- **Pruebas de red**: un análisis completo DEBE seguir probándose sin ninguna conexión ni
  puerto. La consola DEBE probarse en un entorno sin red: sin IA, solo usa su puerto de
  loopback; con IA, solo se conecta al proveedor configurado.
- **Release**: solo se publica si pasan `make test`, `make lint` y `make vuln-check`, si
  `make build-all` compila sin errores y si los artefactos están firmados y con checksum.

## Governance

- Esta constitución prevalece sobre cualquier otra práctica o preferencia del proyecto. Todas las
  especificaciones, planes y tareas generados con Spec Kit DEBEN pasar el "Constitution Check"
  contra estos principios.
- **Enmiendas**: se proponen por escrito, con la motivación, el impacto y el plan de migración,
  y requieren la aprobación del responsable del proyecto. Debilitar los Principios I o III
  requiere una justificación de seguridad documentada.
- **Versionado** (SemVer):
  - MAJOR: eliminar o redefinir de forma incompatible un principio o una regla de gobierno.
  - MINOR: agregar un principio o sección, o ampliar de forma material una guía existente.
  - PATCH: aclaraciones, redacción y correcciones sin efecto semántico.
- **Cumplimiento**: cada revisión de código y cada plan (`/speckit-plan`) DEBEN verificar el
  cumplimiento. Cualquier desviación DEBE quedar justificada en la sección "Complexity Tracking"
  del plan.

**Version**: 3.0.0 | **Ratified**: 2026-11-19 | **Last Amended**: 2026-11-24
