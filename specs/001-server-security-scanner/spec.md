# Feature Specification: Analizador Local de Seguridad para Servidores

**Feature Branch**: `001-server-security-scanner`

**Created**: 2026-11-19

**Status**: Draft

**Input**: User description: "Empezo a construir la herramienta". El contexto viene de la
descripción original del proyecto: una herramienta potente que se ejecute directamente en cada
servidor, sin importar el sistema operativo. Debe analizar el equipo a fondo (vulnerabilidades,
puertos, procesos, programas raros, dependencias, riesgos), indicar paso a paso qué hacer para
corregir cada problema y ofrecer un menú `make` para gestionarla, validarla y usarla. Hay 200
servidores, la mayoría Linux, y no se permiten conexiones remotas ni compartir llaves.

## Clarifications

### Session 2026-11-19

- Q: ¿Qué distribuciones y versiones de sistema operativo debe soportar? → A: No se conoce el
  inventario. Debe servir para cualquier distribución Linux y cualquier SO, con detección
  automática y un modo genérico cuando no se reconozca el sistema.
- Q: ¿Por qué canal se copiará la herramienta y se recogerán los reportes? → A: Se definirá más
  adelante. Queda fuera del alcance de esta especificación.
- Q: ¿La primera versión cubre todos los dominios de análisis o se entrega por etapas? → A: Toda la
  funcionalidad completa en la primera versión: los nueve dominios (FR-008 a FR-016), la
  remediación, la consolidación, el menú y la base offline.
- Q: ¿Debe funcionar en servidores viejos o de 32 bits? → A: Sí. Arquitecturas de 64 y 32 bits
  (x86 y ARM), incluidos sistemas sin soporte del fabricante. Esos sistemas se analizan y se
  marcan como riesgo crítico.
- Q: ¿Debe buscar malware dentro de los archivos del disco, como un antivirus? → A: Sí. Por
  defecto en carpetas de riesgo, con firmas de malware incluidas en la herramienta. El escaneo
  completo del disco queda como opción manual.
- Q: ¿Los resultados se muestran solo al final del análisis o a medida que se encuentran? → A: A
  medida que se encuentran. Cada incidencia aparece en pantalla en cuanto se detecta, con el
  progreso del análisis visible. No hay que esperar al final para ver resultados.
- Q: ¿Qué incidencias aparecen en pantalla mientras escanea? → A: Por defecto, las de severidad
  Media o superior. Las Bajas e informativas solo se cuentan en el progreso y quedan en el
  reporte. El nivel mínimo es ajustable.
- Q: ¿Cómo se tratan las vulnerabilidades del toolchain sin soporte que usa el binario legacy?
  → A: Excepción explícita en la constitución (v1.1.0, ampliada en v1.2.0). govulncheck se corre
  igual y queda un informe de revisión firmado. Un hallazgo alcanzable bloquea el release legacy,
  salvo que el responsable lo acepte como "alcanzable, no explotable" (sin corrección para Go 1.20,
  análisis y mitigación documentados, fuera de CISA KEV, sin afectar la verificación de firma, la
  red ni la escritura, y revalidado en cada release). Cada ejecución legacy muestra la advertencia
  "toolchain sin soporte".

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Analizar un servidor y obtener los hallazgos priorizados (Priority: P1)

Un administrador copia la herramienta a un servidor y la ejecuta en local, sin instalar nada más
y sin abrir ninguna conexión con otros equipos. La herramienta inspecciona el equipo:

- paquetes y dependencias con vulnerabilidades conocidas;
- puertos abiertos y el proceso dueño de cada uno;
- procesos y programas sospechosos;
- mecanismos de persistencia;
- cuentas privilegiadas;
- configuración insegura;
- permisos peligrosos;
- nivel de parches.

Mientras analiza, la herramienta muestra en pantalla cada hallazgo en el momento en que lo
detecta, junto con el progreso: qué área está revisando, cuáles terminaron y cuántos hallazgos
lleva por severidad. El administrador puede empezar a leer y actuar sobre los problemas críticos
sin esperar a que termine. Al final muestra un resumen y deja un reporte en disco con todos los
hallazgos, ordenados por prioridad.

**Why this priority**: es el núcleo del producto. Sin un análisis local y confiable no hay nada
que remediar ni consolidar, y por sí solo ya da visibilidad inmediata sobre el riesgo de un
servidor.

**Independent Test**: ejecutar la herramienta en un servidor de prueba con problemas conocidos
sembrados (un paquete con CVE publicado, un servicio escuchando en todas las interfaces, un
binario sin dueño ejecutándose desde un directorio temporal, un archivo SUID inusual). Verificar
que los cuatro aparecen en el reporte con su severidad y evidencia correctas.

**Acceptance Scenarios**:

1. **Given** un servidor Linux con un paquete instalado que tiene una vulnerabilidad conocida de
   severidad alta, **When** el administrador ejecuta el análisis completo, **Then** el reporte
   incluye un hallazgo con el identificador de la vulnerabilidad, el paquete, la versión
   instalada, la versión corregida y la severidad.
2. **Given** un servicio escuchando en un puerto accesible desde fuera del equipo, **When** se
   ejecuta el análisis, **Then** el reporte indica el puerto, el protocolo, la interfaz, el
   proceso dueño y si está expuesto más allá del propio equipo.
3. **Given** un proceso ejecutándose desde un binario que no pertenece a ningún paquete y que
   vive en una ruta temporal, **When** se ejecuta el análisis, **Then** el proceso aparece como
   sospechoso con su PID, ruta, usuario y el motivo de la sospecha.
4. **Given** un servidor sin acceso a internet, **When** se ejecuta el análisis, **Then** se
   completa usando la base de datos de vulnerabilidades local y el reporte muestra la fecha de
   esa base.
4a. **Given** un análisis recién iniciado con la configuración por defecto, **When** un detector
   encuentra un problema de severidad Media o superior, **Then** ese hallazgo aparece en
   pantalla de inmediato, con su severidad y un resumen, mientras los demás detectores siguen
   trabajando. Si el problema es de severidad Baja o Info, solo incrementa el contador
   correspondiente. El progreso por área permanece visible hasta el final.
5. **Given** que el administrador ejecuta la herramienta sin privilegios de administrador,
   **When** termina el análisis, **Then** el reporte lista qué verificaciones no se pudieron
   hacer por falta de privilegios. El análisis no se aborta.
6. **Given** un análisis en curso, **When** se monitorea la red del servidor, **Then** no se
   observa ningún puerto de escucha nuevo ni conexión saliente atribuible a la herramienta.

---

### User Story 2 - Seguir la guía de remediación paso a paso (Priority: P2)

Después del análisis, el administrador consulta un plan de acción que le dice qué corregir
primero y cómo hacerlo en su sistema concreto. Cada hallazgo trae:

- una explicación del riesgo;
- los pasos exactos para su sistema operativo y distribución;
- la forma de comprobar que quedó corregido.

El administrador puede recorrer el plan en un modo guiado, un hallazgo a la vez. Al volver a
ejecutar el análisis ve qué quedó resuelto, qué sigue pendiente y qué apareció nuevo.

**Why this priority**: es lo que convierte la herramienta en una guía y no solo en un listado
de problemas. Depende de que exista el análisis (P1).

**Independent Test**: tomar un reporte con al menos un hallazgo de cada severidad, aplicar a
mano los pasos sugeridos para uno de ellos, volver a ejecutar el análisis y verificar que la
herramienta lo marca como resuelto, mientras los demás siguen como pendientes.

**Acceptance Scenarios**:

1. **Given** un reporte con hallazgos de varias severidades, **When** el administrador abre el
   plan de acción, **Then** los hallazgos aparecen ordenados por prioridad (severidad,
   explotación conocida y exposición) y cada uno incluye riesgo, pasos y verificación.
2. **Given** un hallazgo de paquete vulnerable en una distribución basada en Debian, **When** el
   administrador lee su remediación, **Then** los pasos usan el gestor de paquetes de esa
   distribución y no el de otra.
3. **Given** un análisis anterior guardado, **When** el administrador ejecuta un nuevo análisis
   después de corregir dos hallazgos, **Then** la herramienta muestra esos dos como resueltos e
   indica cuántos siguen pendientes y cuántos son nuevos.
4. **Given** el modo guiado activo, **When** el administrador avanza por el plan, **Then** ve un
   hallazgo a la vez con sus pasos, y la herramienta nunca aplica cambios por su cuenta.

---

### User Story 3 - Gestionar la herramienta desde un menú (Priority: P3)

El equipo de seguridad usa un menú interactivo para las tareas habituales sin memorizar
comandos:

- construir la herramienta para todos los sistemas operativos;
- ejecutar las validaciones de calidad y seguridad de la propia herramienta;
- lanzar un análisis;
- generar reportes;
- preparar un paquete de distribución.

Cada opción del menú también se puede ejecutar de forma directa, para automatizarla.

**Why this priority**: facilita la adopción por todo el equipo y estandariza cómo se construye y
valida la herramienta. El análisis funciona sin el menú, por eso va detrás de P1 y P2.

**Independent Test**: en una copia limpia del repositorio, abrir el menú, elegir "construir para
todas las plataformas" y verificar que se genera un ejecutable por cada sistema operativo y
arquitectura objetivo. Luego elegir "validar" y verificar que corren las pruebas y los chequeos
de seguridad.

**Acceptance Scenarios**:

1. **Given** el repositorio clonado, **When** un miembro del equipo invoca el menú sin
   argumentos, **Then** ve una lista numerada de acciones con una breve descripción de cada una.
2. **Given** el menú abierto, **When** se elige la opción de construir para todas las
   plataformas, **Then** se obtiene un ejecutable para cada combinación objetivo de sistema
   operativo y arquitectura, junto con sus sumas de verificación.
3. **Given** un pipeline automatizado, **When** se invoca una acción del menú de forma directa
   y no interactiva, **Then** se ejecuta sin pedir datos al usuario y devuelve un código de
   salida que indica si tuvo éxito.

---

### User Story 4 - Consolidar los reportes de toda la flota (Priority: P4)

El responsable de seguridad recoge los reportes de los 200 servidores por un canal propio (sin
que la herramienta se conecte a nada) y los junta en una vista de flota. Esa vista le muestra:

- qué servidores tienen más riesgo;
- qué vulnerabilidades se repiten en más equipos;
- cómo avanza la remediación entre una ronda de análisis y la siguiente.

**Why this priority**: da la visión global que hace falta con 200 servidores, pero cada servidor
ya obtiene valor por sí solo con P1 y P2.

**Independent Test**: generar reportes en al menos tres servidores con sistemas operativos
distintos, copiarlos a un mismo equipo, consolidarlos y verificar que la vista agregada muestra
los totales correctos por servidor y por vulnerabilidad.

**Acceptance Scenarios**:

1. **Given** un conjunto de reportes de varios servidores en una carpeta, **When** el
   responsable ejecuta la consolidación, **Then** obtiene un ranking de servidores por riesgo y
   un listado de las vulnerabilidades ordenadas por número de servidores afectados.
2. **Given** dos rondas de reportes de la misma flota, **When** se consolidan juntas, **Then** la
   vista muestra cuántos hallazgos se resolvieron, cuántos persisten y cuántos son nuevos por
   servidor.
3. **Given** un reporte corrupto o de una versión de formato incompatible dentro de la carpeta,
   **When** se ejecuta la consolidación, **Then** ese archivo se informa como no procesado, con
   el motivo, y los demás se consolidan con normalidad.

---

### User Story 5 - Mantener actualizada la base de vulnerabilidades sin conectar los servidores (Priority: P5)

Un administrador con acceso a internet en un equipo autorizado descarga un paquete actualizado
de la base de datos de vulnerabilidades. Luego lo copia a los servidores por el medio que la
organización permita. La herramienta lo importa y verifica que es íntegro y auténtico antes de
usarlo.

**Why this priority**: asegura que los análisis detecten vulnerabilidades recientes sin romper
la regla de no conectar los servidores. El análisis inicial puede usar la base incluida con la
herramienta.

**Independent Test**: preparar un paquete de base de datos más reciente, importarlo en un
servidor sin red, ejecutar el análisis y verificar que el reporte muestra la nueva fecha. Además,
verificar que un paquete alterado es rechazado.

**Acceptance Scenarios**:

1. **Given** un paquete de base de datos válido y más reciente, **When** se importa en el
   servidor, **Then** los análisis siguientes lo usan y el reporte muestra su fecha.
2. **Given** un paquete de base de datos alterado o con firma inválida, **When** se intenta
   importar, **Then** se rechaza con un mensaje claro y la base anterior sigue en uso.
3. **Given** una base de datos con más de 7 días de antigüedad, **When** se ejecuta un análisis,
   **Then** el resumen y el reporte muestran una advertencia de base desactualizada.

---

### Edge Cases

- **Sistema operativo o distribución no reconocidos**: el análisis ejecuta los detectores
  genéricos que sí apliquen, marca el resto como "no evaluado" con el motivo y termina con
  normalidad.
- **Servidores con muchos paquetes, procesos o archivos** (más de 10 000 paquetes o discos
  muy grandes): el análisis respeta límites de tiempo por detector y reporta qué quedó
  incompleto, en lugar de quedarse colgado. El escaneo de malware por defecto se limita a las
  carpetas de riesgo para no exceder el tiempo objetivo.
- **Sistemas muy antiguos o de 32 bits** (por ejemplo CentOS 6, Windows Server 2008, ARM de
  32 bits): la herramienta se ejecuta, marca el SO como fuera de soporte (Crítico) y declara qué
  verificaciones no fueron posibles por limitaciones del sistema.
- **Contenedores o máquinas virtuales**: el reporte indica que se detectó un entorno
  virtualizado o en contenedor, y qué limitaciones de visibilidad tiene.
- **Base de vulnerabilidades ausente o corrupta**: los detectores que no dependen de ella siguen
  ejecutándose, y el reporte avisa en primer lugar de que no se evaluaron las vulnerabilidades
  de paquetes.
- **Disco lleno o sin permisos de escritura en la ruta de salida**: la herramienta lo informa
  antes de empezar el análisis largo y sugiere otra ruta.
- **Dos ejecuciones al mismo tiempo en el mismo servidor**: la segunda se rechaza con un mensaje
  claro, o usa una salida separada sin corromper la primera.
- **Secretos encontrados** (llaves privadas, contraseñas en texto plano): el reporte muestra la
  ruta y el tipo, pero nunca el secreto completo.
- **ChromeOS sin entorno Linux habilitado**: la documentación indica que se requiere ese
  entorno y qué alcance tiene el análisis ahí.
- **Interrupción del análisis** (Ctrl+C o apagado): no deja archivos temporales sueltos. Los
  hallazgos ya mostrados no se pierden, porque se guardan en disco a medida que aparecen, y el
  reporte parcial queda marcado como incompleto, con las áreas que no llegaron a terminar.
- **Salida no interactiva** (por ejemplo, ejecución desde una tarea programada o redirigida a
  un archivo): los hallazgos se emiten línea a línea, en orden de detección, sin animaciones
  ni barras de progreso que ensucien la salida.

## Requirements *(mandatory)*

### Functional Requirements

**Ejecución y seguridad operativa**

- **FR-001**: La herramienta DEBE ejecutarse en local en el servidor analizado, como un único
  ejecutable, sin instalar dependencias adicionales.
- **FR-002**: La herramienta NO DEBE abrir puertos de escucha, establecer conexiones con otros
  equipos ni requerir credenciales o llaves remotas.
- **FR-003**: Por defecto, la herramienta NO DEBE hacer ninguna conexión de red saliente.
  Cualquier actualización en línea requiere una opción explícita del operador.
- **FR-004**: La herramienta NO DEBE modificar el sistema analizado. Solo puede escribir en su
  propio directorio de salida y de datos.
- **FR-005**: La herramienta DEBE funcionar en cualquier distribución Linux, en Windows, en macOS
  y en ChromeOS (en su entorno Linux), en arquitecturas x86 y ARM de 64 y 32 bits. Esto incluye
  versiones antiguas de SO que ya no tienen soporte del fabricante (por ejemplo CentOS 6 o
  Windows Server 2008), donde la herramienta DEBE ejecutarse y analizar todo lo que el sistema
  permita. DEBE detectar
  automáticamente el SO, la distribución y el gestor de paquetes. Como mínimo DEBE reconocer:
  - las familias Linux Debian/Ubuntu, RHEL/CentOS/Rocky/Alma/Oracle/Fedora, SUSE, Alpine,
    Amazon Linux y Arch;
  - los gestores de paquetes dpkg, rpm, apk y pacman.
- **FR-005a**: Si la distribución no se reconoce, la herramienta DEBE entrar en un modo genérico:
  - identificar el gestor de paquetes disponible por su presencia en el sistema;
  - ejecutar todos los detectores que no dependen de la distribución (puertos, procesos,
    persistencia, cuentas, permisos, secretos, dependencias de aplicaciones);
  - indicar en el reporte que se usó el modo genérico y qué verificaciones quedaron limitadas.
- **FR-005b**: En los sistemas por debajo de los mínimos de la versión principal, la herramienta
  se distribuye en una variante "legacy". Esa variante DEBE mostrar al inicio, y registrar en su
  reporte, la advertencia de que usa un toolchain sin soporte de seguridad y solo debe usarse en
  esos sistemas. Su reporte DEBE ser compatible con la consolidación de flota (FR-027).
- **FR-006**: Cuando se ejecute sin privilegios de administrador, la herramienta DEBE completar
  el análisis posible y listar en el reporte las verificaciones omitidas por falta de privilegios.
- **FR-007**: La herramienta DEBE limitar su consumo de recursos (baja prioridad de CPU y disco,
  límites de tiempo por verificación) para ser segura en servidores de producción.

**Dominios de análisis**

- **FR-008**: DEBE inventariar los paquetes del sistema operativo e identificar los que tengan
  vulnerabilidades conocidas, indicando el identificador, la severidad, la versión instalada y
  la versión corregida.
- **FR-009**: DEBE detectar dependencias de aplicaciones de los ecosistemas comunes (Go, Node.js,
  Python, Java, Ruby, PHP, .NET, Rust) presentes en el equipo, identificar las vulnerables y
  generar un inventario de software (SBOM) en un formato estándar.
- **FR-010**: DEBE listar todos los puertos en escucha con su protocolo, la interfaz de enlace,
  el proceso dueño y una clasificación de exposición (solo local o accesible desde fuera).
- **FR-011**: DEBE identificar procesos y programas sospechosos al menos por estos criterios:
  - binario sin paquete dueño;
  - ejecución desde rutas temporales o binario borrado;
  - nombre que imita procesos del sistema;
  - coincidencia con indicadores de compromiso conocidos incluidos en la herramienta.
- **FR-011a**: DEBE buscar malware en archivos del disco usando firmas e indicadores incluidos en
  la herramienta, que se actualizan con el mismo paquete offline que la base de
  vulnerabilidades.
  - Por defecto revisa solo las carpetas de riesgo: directorios temporales, carpetas de usuarios,
    raíces de sitios web y ejecutables referenciados por procesos o por mecanismos de
    persistencia.
  - Un escaneo completo del disco DEBE estar disponible como opción manual explícita, y DEBE
    mostrar una advertencia de duración estimada antes de empezar.
  - Cada coincidencia DEBE reportar la ruta, el hash del archivo, la firma que coincidió y los
    pasos para aislarlo e investigarlo. La herramienta NO DEBE borrar ni mover el archivo.
- **FR-012**: DEBE enumerar los mecanismos de persistencia (tareas programadas, servicios,
  elementos de inicio, módulos de kernel) y señalar los que no sean estándar o no tengan dueño
  conocido.
- **FR-013**: DEBE revisar cuentas y privilegios: cuentas con privilegios de administrador,
  cuentas sin contraseña, reglas de elevación de privilegios y llaves de acceso autorizadas.
- **FR-014**: DEBE evaluar la configuración de seguridad contra controles de buenas prácticas
  reconocidos (CIS Benchmarks) aplicables al sistema operativo detectado: acceso remoto,
  firewall, auditoría, parámetros del kernel o del sistema y protecciones nativas del SO.
- **FR-015**: DEBE detectar archivos con permisos peligrosos (SUID/SGID inusuales, archivos
  modificables por cualquiera en rutas sensibles) y secretos expuestos en texto plano.
- **FR-016**: DEBE reportar el nivel de parches del sistema: versión del SO o kernel, si la
  versión está fuera de soporte del fabricante y si hay un reinicio pendiente para aplicar
  actualizaciones. Un SO fuera de soporte DEBE generar un hallazgo de severidad Crítica, cuya
  remediación sea migrar o actualizar a una versión con soporte.
- **FR-017**: Cada dominio de análisis DEBE poder activarse o desactivarse por separado, y el
  reporte DEBE indicar qué dominios se ejecutaron. Por defecto se ejecutan todos.
- **FR-017a**: La primera versión entregable DEBE incluir los nueve dominios de análisis
  (FR-008 a FR-016) completos. No se acepta una entrega parcial por dominios.

**Hallazgos y remediación**

- **FR-018**: Cada hallazgo DEBE incluir:
  - identificador estable, título, categoría y severidad (Crítica, Alta, Media, Baja o Info);
  - evidencia concreta;
  - explicación del riesgo;
  - pasos de remediación específicos para el SO y la distribución detectados;
  - método de verificación;
  - referencias.
- **FR-018a**: La herramienta DEBE mostrar cada hallazgo de severidad Media o superior en pantalla
  en cuanto se detecta, sin esperar a que termine el análisis. Los hallazgos de severidad Baja e
  Info no se listan en vivo, pero sí suman en el contador de progreso y quedan completos en el
  reporte. El operador DEBE poder cambiar el nivel mínimo que se muestra en vivo, desde Info
  hasta Crítica. Cada línea en vivo indica la severidad, el área, el título y la evidencia
  principal. Los detalles completos (riesgo, remediación, verificación) quedan
  en el reporte y en el modo guiado.
- **FR-018b**: Durante el análisis, la herramienta DEBE mostrar el progreso de forma continua:
  - áreas terminadas, en curso y pendientes;
  - contador de hallazgos por severidad;
  - tiempo transcurrido.
- **FR-018c**: Los hallazgos DEBEN guardarse en disco a medida que se detectan, de modo que una
  interrupción conserve todo lo encontrado hasta ese momento.
- **FR-018d**: Cuando la salida no sea una terminal interactiva, la herramienta DEBE emitir los
  hallazgos en vivo como líneas de texto simples (o en formato estructurado, línea por línea, si
  se solicita), sin elementos visuales animados.
- **FR-019**: Cuando la fuente de datos lo provea, cada vulnerabilidad DEBE incluir su
  puntuación CVSS y si tiene explotación conocida activa.
- **FR-020**: La herramienta DEBE generar un plan de acción priorizado que combine severidad,
  explotación conocida y exposición (por ejemplo, un servicio vulnerable expuesto a la red tiene
  más prioridad que un paquete vulnerable sin servicio activo).
- **FR-021**: La herramienta DEBE ofrecer un modo guiado que presente el plan un hallazgo a la
  vez, con sus pasos y su verificación, sin aplicar cambios.
- **FR-022**: La herramienta DEBE comparar un análisis con uno anterior del mismo servidor y
  clasificar cada hallazgo como resuelto, pendiente o nuevo.

**Reportes y consolidación**

- **FR-023**: Cada análisis DEBE generar un reporte estructurado y legible por máquina, con un
  formato versionado y documentado, además de un reporte legible para personas que se pueda
  abrir sin conexión a internet.
- **FR-024**: Cada reporte DEBE incluir:
  - identificador estable del servidor y nombre del equipo;
  - SO, versión y arquitectura;
  - fecha y hora, y duración;
  - versión de la herramienta y fecha de la base de vulnerabilidades;
  - nivel de privilegios y dominios ejecutados.
- **FR-025**: Los reportes DEBEN guardarse con permisos que solo permitan leerlos al usuario
  que ejecutó la herramienta, y DEBEN ocultar el contenido de cualquier secreto detectado.
- **FR-026**: La herramienta DEBE terminar con un código de salida que refleje la severidad
  máxima encontrada, para poder automatizarla en local (tareas programadas).
- **FR-027**: La herramienta DEBE consolidar un conjunto de reportes de varios servidores en una
  vista de flota sin conexión. La vista DEBE incluir un ranking de riesgo por servidor, las
  vulnerabilidades más extendidas y el avance entre rondas.
- **FR-028**: La consolidación DEBE informar los reportes que no pudo procesar (corruptos o de
  formato incompatible) sin interrumpir el resto.

**Base de vulnerabilidades**

- **FR-029**: La herramienta DEBE funcionar totalmente sin conexión, con una base de
  vulnerabilidades local.
- **FR-030**: DEBE poder importar un paquete actualizado de la base de vulnerabilidades
  generado en otro equipo, y verificar su integridad y autenticidad antes de usarlo.
- **FR-031**: DEBE advertir en el resumen y en el reporte cuando la base de vulnerabilidades
  tenga más de 7 días de antigüedad.

**Gestión y uso**

- **FR-032**: El proyecto DEBE ofrecer un menú interactivo con las acciones principales:
  construir para la plataforma actual y para todas las plataformas, ejecutar pruebas, validar la
  calidad y seguridad del código, analizar, generar reportes, preparar distribución y limpiar.
- **FR-033**: Cada acción del menú DEBE poder ejecutarse de forma directa y no interactiva.
- **FR-034**: La construcción para todas las plataformas DEBE producir un ejecutable por cada
  combinación objetivo de SO y arquitectura, junto con sus sumas de verificación.
- **FR-035**: La herramienta DEBE ofrecer ayuda integrada para cada comando. Todos los mensajes y
  reportes de cara al usuario DEBEN estar en español.

### Key Entities

- **Servidor (Host)**: el equipo analizado. Atributos: identificador estable, nombre, SO,
  versión, arquitectura, tipo de entorno (físico, virtual o contenedor).
- **Análisis (Scan)**: una ejecución de la herramienta en un servidor. Atributos: fecha, duración,
  versión de la herramienta, versión de la base de vulnerabilidades, privilegios, dominios
  ejecutados, estado (completo, parcial o interrumpido). Pertenece a un Servidor y contiene
  Hallazgos.
- **Hallazgo (Finding)**: un problema detectado. Atributos: identificador estable, categoría,
  severidad, prioridad, evidencia, riesgo, remediación, verificación, referencias, estado frente
  al análisis anterior (nuevo, pendiente o resuelto).
- **Paso de Remediación**: una acción concreta y ordenada dentro de un Hallazgo, específica para
  el SO o la distribución, con su verificación.
- **Plan de Acción**: la lista priorizada de los Hallazgos de un Análisis.
- **Componente de Software**: un paquete del sistema o una dependencia de aplicación del
  inventario. Atributos: nombre, versión, ecosistema, origen y vulnerabilidades asociadas.
- **Base de Vulnerabilidades**: el conjunto local de datos de vulnerabilidades, junto con las
  firmas de malware e indicadores de compromiso. Atributos: versión, fecha de generación,
  fuentes incluidas, firma de autenticidad.
- **Vista de Flota**: la agregación de varios Análisis de distintos Servidores, con ranking y
  avance entre rondas.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: Un administrador puede llevar la herramienta a un servidor nuevo y obtener el primer
  reporte completo en menos de 15 minutos en total (copia + ejecución), sin instalar nada
  adicional.
- **SC-002**: En un servidor típico (menos de 2 000 paquetes), el análisis por defecto, que
  incluye el escaneo de malware en carpetas de riesgo, termina en menos de 10 minutos, y la carga
  de CPU que añade no supera el equivalente a un núcleo. El escaneo completo del disco no tiene
  este límite.
- **SC-002a**: La primera señal de progreso aparece en pantalla en menos de 10 segundos desde el
  inicio. Cada hallazgo visible en vivo (Media o superior por defecto) se muestra en menos de 2
  segundos desde que se detecta. Nunca pasan más de 5 segundos sin que se actualice el progreso.
- **SC-003**: Durante el análisis se observan 0 conexiones de red nuevas (entrantes o salientes)
  y 0 modificaciones fuera del directorio de la herramienta, verificado con monitoreo externo.
- **SC-004**: En un servidor de prueba con problemas sembrados, la herramienta detecta al menos
  el 95 % de las vulnerabilidades de paquetes conocidas, el 100 % de los puertos expuestos y
  los procesos sospechosos sembrados, y el 100 % de las muestras de prueba estándar de malware
  (por ejemplo, el archivo de prueba EICAR) colocadas en carpetas de riesgo.
- **SC-005**: El 100 % de los hallazgos de severidad Media o superior incluye pasos de
  remediación y un método de verificación específicos del SO detectado.
- **SC-006**: Un administrador sin experiencia previa con la herramienta corrige su primer
  hallazgo crítico siguiendo solo la guía, en el primer intento, en al menos el 90 % de los
  casos de prueba.
- **SC-007**: La herramienta funciona sin errores fatales en las tres familias principales de SO
  (Linux, Windows, macOS), en todas las familias Linux listadas en FR-005 y en al menos una
  distribución no reconocida, en la que completa el análisis en modo genérico. También se ejecuta
  en al menos un sistema de 32 bits y en uno fuera de soporte del fabricante.
- **SC-008**: Consolidar 200 reportes toma menos de 2 minutos y produce un ranking de riesgo por
  servidor correcto frente a un conteo manual.
- **SC-009**: El tiempo que el equipo de seguridad dedica a evaluar la flota completa baja al
  menos un 70 % frente al proceso manual actual.

## Assumptions

- No se conoce el inventario exacto de sistemas operativos de los 200 servidores. Se sabe que la
  mayoría son Linux, de distribuciones no determinadas. Windows, macOS y ChromeOS se soportan con
  el mismo alcance de producto, aunque algunos detectores puedan tener menos profundidad en esos
  sistemas.
- En ChromeOS solo se soporta la ejecución dentro de su entorno Linux oficial, porque el sistema
  base no permite ejecutar programas propios fuera del modo desarrollador.
- El canal para copiar la herramienta a los servidores y recoger los reportes se definirá más
  adelante y queda fuera del alcance. La herramienta solo produce archivos locales
  autocontenidos, y no implementa ningún transporte.
- Los análisis se ejecutan normalmente con privilegios de administrador para obtener la cobertura
  completa. La ejecución sin privilegios se soporta con cobertura reducida y declarada.
- La herramienta solo guía. No aplica correcciones automáticas (constitución, Principio III).
- La detección de vulnerabilidades se basa en inventario de versiones, configuración y evidencia
  observable, no en pruebas de explotación.
- Las bases de vulnerabilidades públicas (avisos de cada distribución, bases abiertas de
  vulnerabilidades, catálogos de explotación conocida) son la fuente de datos de referencia, y
  su redistribución en un paquete offline está permitida por sus licencias.
- Los controles de configuración siguen los CIS Benchmarks en su nivel 1 como base.
- El idioma de la interfaz y de los reportes es el español.
- El análisis de contenido de archivos se limita a lo necesario para detectar secretos y
  configuraciones. No se indexa información personal de usuarios.
