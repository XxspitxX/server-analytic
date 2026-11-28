# Feature Specification: Consola de análisis interactiva con IA local

**Feature Branch**: `008-analysis-console`

**Created**: 2026-11-24

**Status**: Draft

**Input**: User description: "bro requiero que se realice un sistema más completo, parecido al que
hicimos para analizar logs, con interacción con posible IA local con vllm, o cualquiera a futuro
con un yaml, y que podamos tener filtros, gráficas, tablas para darle una mejor solución a los
problemas, ya que algunas cosas siento que me dice que son malware pero puede que no, quiero
información real, procesos reales y soluciones que pueda incluir en mi máquina, que pueda ir a esa
ruta, o poder hacer commands en terminal abriéndola"

## Contexto

Hoy el resultado del análisis se revisa en el reporte HTML estático:

- solo tiene dos filtros (severidad mínima y área);
- no tiene gráficas;
- muestra lo que se vio **en el momento del análisis**, sin forma de comprobar si sigue igual.

La ficha de malware (spec 006) ya trae familia, confianza, veredicto y los procesos, conexiones
y persistencia vinculados. Aun así, el operador no puede confirmar desde el reporte si una
alerta es real o un falso positivo. El reporte tampoco le deja ir a la carpeta ni abrir una
terminal ahí para trabajar.

El responsable ya usa una herramienta propia para analizar logs (`log-analyzer`). Es una
consola web local con:

- filtros, gráficas enlazadas a los filtros y tablas;
- análisis con IA, si un archivo YAML configura un servidor compatible con OpenAI (vLLM,
  llama.cpp, Ollama…);
- reglas fijas cuando no hay IA.

Esta spec trae esa experiencia a Server Analytic. Agrega una **consola de análisis** que el
operador abre en su propio equipo para:

1. explorar los hallazgos con filtros, tablas y gráficas;
2. comprobar en vivo, con datos reales del equipo, si una alerta es real;
3. actuar en su máquina: ir a la ruta, abrir su terminal ahí con el comando a la vista o
   iniciar la sesión paso a paso;
4. preguntarle a una IA, que puede ser local o configurada en YAML.

**Impacto en la constitución (v2.3.0).** Hacen falta tres enmiendas, que deben aprobarse antes
de `/speckit-plan`:

- **Principio I**: hoy la herramienta "NO DEBE abrir puertos de escucha" y el reporte HTML es
  estático. La consola escucha solo en loopback, la inicia el operador de forma explícita y es
  temporal (FR-001 a FR-009).
- **Principio I y Principio VII**: hoy no hay "ninguna conexión de red saliente" y la
  herramienta "no envía datos a ningún destino". La IA es opcional y se activa solo si el YAML
  la configura. Un servidor de IA fuera de localhost o de la red privada exige además un
  permiso explícito (FR-030 a FR-038).

Debilitar el Principio I exige una justificación de seguridad documentada (Governance). Las
salvaguardas de esta spec son esa justificación. El análisis sigue siendo 100 % offline y de
solo lectura, y Apply no cambia.

## Clarifications

### Session 2026-11-24

- Q: Where should the new interactive console run? → A: As a local web console, like
  log-analyzer. It starts only when the operator explicitly asks for it, listens only on
  127.0.0.1, uses a one-time token and stops when closed or idle. A server policy can disable
  it. Principle I must be amended with a security justification.
- Q: Which AI servers may the console send finding data to? → A: Any OpenAI-compatible server
  in the YAML. Addresses outside localhost or private networks need `allow-remote: true` and
  show a visible warning. Secrets are always redacted, and the AI never runs anything.
- Q: What should "open a terminal and run commands" do for a finding? → A: Open the operator's
  own terminal in the finding's folder with the suggested command shown. The operator types or
  pastes it, and the tool never types into the shell. Apply stays as it is today, in the
  terminal and with all its safeguards.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Explorar los hallazgos con filtros, tablas y gráficas (Priority: P1)

El operador termina un análisis y abre la consola. Ve un resumen con gráficas:

- hallazgos por severidad;
- hallazgos por área;
- los paquetes, rutas y procesos con más hallazgos;
- avance de las soluciones.

Debajo hay una tabla de hallazgos que puede ordenar y filtrar. Los filtros son:

- severidad;
- área;
- texto libre;
- ruta;
- paquete;
- estado (abierto, falso positivo, aceptado);
- confianza y veredicto del malware;
- si tiene solución aplicable;
- explotación conocida;
- archivo de prueba.

Al pulsar una parte de una gráfica, ese valor se aplica como filtro. Lo filtrado se puede
exportar.

**Why this priority**: es la base de todo lo demás. Sin una forma rápida de encontrar y ordenar
los hallazgos, comprobar o resolver uno concreto sigue siendo lento con cientos de resultados.

**Independent Test**: abrir la consola sobre un reporte de referencia con más de 1 000
hallazgos. Filtrar "malware, confianza heurística, carpeta /home" y comprobar que la tabla, los
contadores y las gráficas muestran solo esos hallazgos. Pulsar la barra "Alta" de la gráfica de
severidad y ver que el filtro se agrega.

**Acceptance Scenarios**:

1. **Given** un análisis terminado, **When** el operador inicia la consola, **Then** se abre el
   último reporte de ese equipo con el resumen, las gráficas y la tabla de hallazgos.
2. **Given** la tabla de hallazgos, **When** el operador combina filtros (por ejemplo área =
   malware, severidad ≥ Alta, ruta contiene `/tmp`), **Then** la tabla, los contadores y todas
   las gráficas muestran solo los hallazgos que cumplen todos los filtros.
3. **Given** una gráfica, **When** el operador pulsa una barra o un sector, **Then** ese valor
   se agrega como filtro y se puede quitar desde la barra de filtros.
4. **Given** un conjunto filtrado, **When** el operador exporta, **Then** obtiene un CSV y un
   JSON con exactamente esas filas, guardados en su equipo.
5. **Given** la consola con filtros puestos, **When** el operador recarga la página o vuelve a
   abrirla, **Then** recupera los filtros de su última sesión en ese navegador.
6. **Given** varios reportes del mismo equipo, **When** el operador elige "Comparar", **Then**
   ve qué hallazgos son nuevos, cuáles se resolvieron y cuáles siguen, con una gráfica de
   evolución.

---

### User Story 2 - Comprobar en vivo si una alerta es real (Priority: P1)

El operador sospecha que un hallazgo de malware es un falso positivo. En su ficha pulsa
"Comprobar ahora". La consola lee, en ese momento y sin modificar nada:

- si el archivo sigue ahí y si su hash es el mismo que en el análisis;
- qué paquete o dependencia lo instaló, y si el archivo coincide con lo que ese paquete
  registró;
- su firma digital, cuando el sistema la tiene;
- los procesos reales que lo ejecutan ahora: PID, usuario, proceso padre y su cadena, línea de
  comando, inicio, CPU y memoria;
- las conexiones de esos procesos y los puertos en los que escuchan;
- la persistencia que lo vuelve a arrancar.

Con eso la consola muestra **por qué se marcó**: la regla, la heurística o el hash que
coincidió. También muestra las **señales a favor y en contra** de que sea malware, con una
sugerencia: "Confirmado", "Probable falso positivo" o "Sin decidir". El operador puede marcarlo
como "Falso positivo" o "Aceptado", con un motivo. La marca se guarda en su equipo, se aplica en
los análisis siguientes y se puede deshacer.

**Why this priority**: es la queja principal del responsable ("me dice que son malware pero
puede que no"). Decidir con datos reales y actuales evita borrar programas legítimos y evita
ignorar malware real.

**Independent Test**: preparar un equipo de prueba con dos archivos señalados por heurística.

- Uno es legítimo: pertenece a un paquete, no está modificado y no tiene conexiones.
- El otro es sospechoso: no tiene dueño, corre desde `/tmp` y tiene una conexión saliente.

Pulsar "Comprobar ahora" en ambos. El primero debe salir como "Probable falso positivo", con
las señales que lo justifican. El segundo debe salir como "Confirmado" o "Sin decidir", con el
proceso y la conexión reales.

**Acceptance Scenarios**:

1. **Given** un hallazgo de malware, **When** el operador pulsa "Comprobar ahora", **Then** la
   consola muestra el estado actual del archivo, sus procesos, conexiones y persistencia, y
   señala lo que cambió desde el análisis (por ejemplo "el proceso 4312 ya no existe" o "el hash
   cambió").
2. **Given** la comprobación, **When** termina, **Then** muestra por qué se marcó el hallazgo,
   las señales a favor y en contra, y una sugerencia de veredicto que explica sus motivos.
3. **Given** un hallazgo, **When** el operador lo marca como "Falso positivo" con un motivo,
   **Then**:
   - la marca queda registrada con el hash del archivo;
   - en el análisis siguiente el hallazgo aparece como "Falso positivo (marcado por el
     operador)", con severidad Info y fuera del plan de soluciones.
4. **Given** un archivo marcado como falso positivo, **When** su hash cambia, **Then** la marca
   deja de valer y el hallazgo vuelve con su severidad original y el aviso "el archivo cambió
   desde que se marcó".
5. **Given** una marca, **When** el operador la deshace, **Then** el hallazgo vuelve a su estado
   original en la consola y en el análisis siguiente.
6. **Given** que la consola corre sin privilegios de administrador, **When** comprueba procesos
   de otros usuarios, **Then** dice exactamente qué no pudo ver y por qué, y no lo presenta como
   "sin procesos".

---

### User Story 3 - Ir a la ruta y abrir mi terminal ahí (Priority: P1)

Desde cualquier hallazgo o solución con una ubicación, el operador puede:

- "Abrir carpeta": abre el explorador de archivos de su escritorio en esa carpeta, con el archivo
  seleccionado cuando el sistema lo permite;
- "Abrir terminal aquí": abre su terminal en esa carpeta con el comando sugerido a la vista;
- "Copiar comando";
- "Resolver paso a paso": abre su terminal con la sesión guiada de esa solución, como el enlace
  "Resolver" de hoy.

La herramienta nunca escribe ni ejecuta nada en esa terminal.

**Why this priority**: es lo que el responsable pidió para resolver en su máquina ("que pueda ir
a esa ruta, o poder hacer commands en terminal abriéndola"). Une la consola con la corrección
que ya existe.

**Independent Test**: en un hallazgo de dependencia Python dentro de un venv, pulsar "Abrir
terminal aquí". Debe abrirse la terminal del escritorio en la carpeta del proyecto, con el
comando de la solución impreso y sin ejecutar. Pulsar "Abrir carpeta" y ver el explorador en esa
carpeta.

**Acceptance Scenarios**:

1. **Given** un hallazgo con una ruta existente en este equipo, **When** el operador pulsa
   "Abrir carpeta", **Then** se abre el explorador de archivos del escritorio en esa carpeta.
2. **Given** el mismo hallazgo, **When** pulsa "Abrir terminal aquí", **Then**:
   - se abre la terminal del operador en esa carpeta;
   - el comando sugerido se muestra como texto para copiar o pegar;
   - nada se ejecuta solo.
3. **Given** una solución del plan, **When** pulsa "Resolver paso a paso", **Then** se abre su
   terminal con la sesión guiada de esa solución (`fix <ID> --steps`), con todas las
   salvaguardas actuales.
4. **Given** un reporte de **otro** equipo (otro identificador de host), **When** el operador
   intenta abrir carpeta, terminal o la sesión guiada, **Then** la consola se niega a hacerlo y
   solo ofrece copiar el comando para ejecutarlo en el equipo correcto.
5. **Given** una ruta que ya no existe, **When** pulsa "Abrir carpeta" o "Abrir terminal aquí",
   **Then** la consola lo dice y ofrece abrir la carpeta existente más cercana.
6. **Given** un equipo sin terminal ni explorador detectables, **When** pulsa una de esas
   acciones, **Then** la consola dice qué no encontró y muestra la ruta y el comando para
   copiarlos.

---

### User Story 4 - Preguntarle a la IA sobre un hallazgo (Priority: P2)

Si el YAML configura un servidor de IA, la consola muestra un chat. El chat sirve para todo el
análisis, para un hallazgo o para una solución. El operador puede preguntar, por ejemplo:

- "¿esto es malware de verdad?";
- "¿qué hace este proceso?";
- "¿en qué orden resuelvo esto?".

La IA responde con la evidencia del reporte y de la comprobación en vivo, y cita qué datos usó.
Los comandos que proponga aparecen marcados como "sugerido por la IA, no verificado". Solo se
pueden copiar: nunca se ejecutan ni se convierten en una solución aplicable.

Sin IA configurada, el chat no aparece y las explicaciones salen de reglas fijas: el mismo
hallazgo siempre da la misma explicación.

**Why this priority**: ayuda a interpretar casos dudosos, pero las historias 1 a 3 ya dan valor
sin ella, y la IA es opcional.

**Independent Test**: configurar en el YAML un servidor local compatible con OpenAI. Abrir un
hallazgo de malware y preguntar "¿es un falso positivo?". La respuesta debe usar la evidencia
del hallazgo. El panel "Datos enviados" debe mostrar qué se envió, con los secretos
enmascarados. Quitar el proveedor del YAML, reiniciar la consola y ver que el chat desaparece y
el resto sigue igual.

**Acceptance Scenarios**:

1. **Given** un proveedor de IA configurado y accesible, **When** el operador abre la consola,
   **Then** ve el chat y un indicador con el proveedor, el modelo y si el servidor responde.
2. **Given** una pregunta sobre un hallazgo, **When** la IA responde, **Then** la respuesta
   indica en qué evidencia se basa, y el operador puede ver exactamente qué datos se enviaron.
3. **Given** que la evidencia contiene secretos detectados, **When** se envía a la IA, **Then**
   los secretos van enmascarados, igual que en el reporte.
4. **Given** una respuesta de la IA con un comando, **When** se muestra, **Then** va marcada
   como "sugerido por la IA, no verificado". Se puede copiar, pero no ejecutar desde la consola
   ni abrir ya escrito en la terminal.
5. **Given** un proveedor con dirección fuera de localhost o de la red privada y sin
   `allow-remote: true`, **When** la consola inicia, **Then** no lo usa y explica qué falta. Con
   el permiso puesto, muestra en todo momento el aviso "los datos salen de este equipo hacia
   <servidor>".
6. **Given** que el servidor de IA no responde o tarda más que el tiempo configurado, **When**
   el operador pregunta, **Then** recibe un mensaje claro, y el resto de la consola sigue
   funcionando.
7. **Given** un nombre de archivo o una línea de comando del sistema analizado con texto que
   parece una instrucción para la IA, **When** se envía como contexto, **Then** la IA lo recibe
   marcado como dato. Nada de lo que responda puede ejecutar acciones ni cambiar marcas.

---

### User Story 5 - Ver tendencias y la flota (Priority: P3)

El operador carga varios reportes, del mismo equipo en distintas fechas o de varios equipos. La
consola muestra:

- la evolución de los hallazgos por severidad;
- los hallazgos que más se repiten en la flota;
- los equipos con más riesgo.

Usa los mismos filtros y gráficas enlazadas, y no abre conexiones con otros equipos.

**Why this priority**: es útil para priorizar en 200 servidores, pero la consolidación de flota
ya existe (`fleet`). Esta historia solo la lleva a la consola.

**Independent Test**: cargar tres reportes de dos equipos y verificar que la gráfica de
evolución, la tabla por equipo y los filtros coinciden con la salida de `fleet` para los mismos
reportes.

**Acceptance Scenarios**:

1. **Given** varios reportes elegidos por el operador, **When** los carga, **Then** la consola
   muestra la vista de flota con los mismos totales que el comando de consolidación.
2. **Given** la vista de flota, **When** el operador filtra por un hallazgo, **Then** ve en qué
   equipos está.
3. **Given** reportes de otros equipos, **When** el operador mira un hallazgo, **Then** las
   acciones locales (carpeta, terminal, comprobar en vivo) no están disponibles, y sí el comando
   para copiar.

---

### Edge Cases

- **No hay ningún reporte** en el equipo. La consola lo dice y ofrece cargar un archivo de
  reporte o ejecutar un análisis desde la terminal. No ejecuta el análisis sola.
- **Reporte de una versión de esquema anterior.** Se abre con lo que tenga, sin fallar. Las
  funciones que necesitan campos nuevos se muestran como "no disponibles en este reporte".
- **El puerto configurado está ocupado.** La consola usa otro puerto libre de loopback y lo
  muestra, o falla con un mensaje claro si el operador fijó el puerto de forma explícita.
- **Equipo sin navegador**, por ejemplo un servidor sin escritorio. La consola imprime la
  dirección con el token y recuerda que solo atiende desde ese mismo equipo. El reporte
  estático y `fix` siguen disponibles.
- **Petición sin token, con token inválido o desde un origen que no es loopback.** Se rechaza
  sin revelar datos. Esto incluye los intentos de rebinding de DNS, es decir, un `Host` u
  `Origin` que no es local.
- **Otra persona del mismo equipo** intenta usar la consola. Sin el token no puede, y el token
  solo se muestra a quien la inició.
- **Inactividad.** Pasado el tiempo configurado (30 minutos por defecto), la consola se detiene
  sola. También se detiene con Ctrl+C en su terminal.
- **Política del servidor o opción que deshabilita la consola.** El comando se niega a
  iniciarla y explica por qué.
- **Reporte muy grande** (más de 50 000 hallazgos). Los filtros y las gráficas siguen
  respondiendo. La tabla carga por páginas.
- **Datos del sistema analizado con HTML o scripts** en rutas, nombres o líneas de comando. Se
  muestran como texto y nunca se interpretan.
- **Rutas con espacios, comillas, saltos de línea o caracteres de control.**
  - "Abrir carpeta" y "Abrir terminal aquí" pasan la ruta como argumento, nunca dentro de una
    línea de shell.
  - Una ruta con caracteres de control no se abre: se muestra para copiarla.
- **El proceso terminó o el archivo se movió entre el análisis y la comprobación.** Se informa
  como cambio, no como error.
- **Dos consolas a la vez** en el mismo equipo. Cada una tiene su propio puerto y token. Las
  marcas de falso positivo no se pierden ni se pisan.
- **Marca de falso positivo hecha en otro equipo.** No se aplica aquí: las marcas son por
  equipo.
- **Servidor de IA que devuelve un error o una respuesta vacía.** Se muestra el error y se
  puede reintentar.
- **Modelo configurado que no existe en el servidor.** La consola lo dice y muestra los modelos
  disponibles.
- **YAML mal formado o con campos desconocidos.** La consola inicia sin IA y muestra el error
  con la línea. Nunca adivina valores.

## Requirements *(mandatory)*

### Functional Requirements

**Inicio y seguridad de la consola**

- **FR-001**: La consola DEBE iniciarse solo con un comando explícito del operador en una
  terminal interactiva. El análisis, las tareas programadas, los reportes y el enlace "Resolver"
  NUNCA la inician.
- **FR-002**: La consola DEBE escuchar solo en direcciones de loopback (127.0.0.1 o ::1). NO
  DEBE poder configurarse para escuchar en otras interfaces.
- **FR-003**: Cada inicio DEBE generar un token aleatorio de un solo uso por sesión. La consola
  DEBE rechazar toda petición sin el token válido. El token solo se muestra en la terminal de
  quien la inició y en la dirección que abre el navegador.
- **FR-004**: La consola DEBE rechazar las peticiones cuyo `Host` u `Origin` no sean de
  loopback, para impedir el rebinding de DNS. NO DEBE permitir el acceso desde páginas de otros
  orígenes.
- **FR-005**: La consola DEBE detenerse con Ctrl+C y tras un tiempo de inactividad configurable
  (30 minutos por defecto). Al detenerse, NO DEBE quedar ningún proceso en segundo plano.
- **FR-006**: La consola DEBE poder deshabilitarse con una opción de la herramienta y con una
  política del servidor, igual que Apply (salvaguarda S10).
- **FR-007**: La consola NO DEBE modificar el sistema analizado. Solo puede:
  - leer el estado del equipo (FR-015);
  - escribir en el directorio propio de la herramienta: marcas, registro y preferencias;
  - abrir el explorador de archivos y la terminal del usuario actual (FR-021 a FR-025).
- **FR-008**: La consola NO DEBE aplicar soluciones por sí misma. Corregir siempre pasa por la
  terminal (`fix`, Apply, sesión paso a paso), con todas las salvaguardas actuales.
- **FR-009**: Cada acción de la consola que salga del navegador DEBE quedar en el registro
  auditable de la herramienta, con quién, cuándo, qué hallazgo y qué ruta. Esto incluye:
  - abrir una carpeta o una terminal;
  - iniciar la sesión guiada;
  - marcar o desmarcar un hallazgo;
  - enviar una consulta a la IA (se registran el proveedor y el tamaño, no el contenido).

**Exploración**

- **FR-010**: La consola DEBE abrir por defecto el último reporte del equipo. También DEBE poder
  abrir cualquier archivo de reporte que el operador elija.
- **FR-011**: La consola DEBE ofrecer filtros combinables por:
  - severidad;
  - área;
  - texto libre (título, ruta, paquete, CVE);
  - ruta;
  - paquete o dependencia;
  - estado (abierto, falso positivo, aceptado);
  - confianza y veredicto de malware;
  - solución aplicable o solo guía;
  - explotación conocida;
  - archivo de prueba;
  - equipo, en la vista de flota.
- **FR-012**: La consola DEBE mostrar, como mínimo, estas gráficas:
  - hallazgos por severidad;
  - hallazgos por área;
  - los 10 paquetes, rutas y procesos con más hallazgos;
  - soluciones por estado;
  - con varios reportes, la evolución en el tiempo.

  Todas DEBEN reflejar los filtros activos. Pulsar un elemento de una gráfica DEBE agregarlo
  como filtro.
- **FR-013**: La tabla de hallazgos DEBE poder ordenarse por cualquier columna, elegir sus
  columnas y abrir el detalle completo de un hallazgo: su ficha, su evidencia, su solución y sus
  pasos.
- **FR-014**: La consola DEBE exportar el conjunto filtrado a CSV y JSON, guardados en el equipo
  del operador.

**Comprobación en vivo y falsos positivos**

- **FR-015**: "Comprobar ahora" DEBE leer el estado actual de un hallazgo sin modificar nada.
  Para un archivo, lee:
  - su existencia y su hash;
  - el paquete o la dependencia dueña, y si el archivo coincide con lo que ese paquete registró;
  - su firma, cuando el sistema la tiene.

  Para los procesos, lee los que ejecutan el archivo (PID, usuario, cadena de procesos padre,
  línea de comando, inicio, CPU y memoria), sus conexiones y los puertos en escucha. También
  lee la persistencia vinculada.
- **FR-016**: La comprobación DEBE señalar las diferencias con el momento del análisis: hash
  distinto, proceso nuevo o terminado, conexión nueva, archivo borrado o movido.
- **FR-017**: Para cada hallazgo de malware, la consola DEBE mostrar:
  - por qué se marcó: el hash, la regla o la heurística, con su evidencia;
  - las señales a favor y en contra, por ejemplo "pertenece al paquete X y no está modificado",
    "se ejecuta desde una carpeta temporal" o "no tiene dueño";
  - una sugerencia ("Confirmado", "Probable falso positivo" o "Sin decidir"), calculada con
    reglas fijas y explicada.
- **FR-018**: El operador DEBE poder marcar un hallazgo como "Falso positivo" o "Aceptado", con
  un motivo obligatorio, y deshacer la marca. Las marcas:
  - se guardan en el directorio de la herramienta de ese equipo, con permisos restrictivos;
  - se identifican por la huella del hallazgo y, en los archivos, por su hash.
- **FR-019**: En los análisis siguientes, un hallazgo marcado DEBE aparecer con su marca, quién
  la puso, cuándo y por qué. Su severidad baja a Info y sale del plan de soluciones. Si el hash
  del archivo cambia, la marca DEBE dejar de valer, y el hallazgo vuelve con su severidad
  original y un aviso.
- **FR-020**: Si faltan privilegios para ver procesos, conexiones o archivos de otros usuarios,
  la comprobación DEBE decir exactamente qué no pudo ver. NO DEBE presentarlo como ausencia.

**Acciones en el equipo**

- **FR-021**: "Abrir carpeta" DEBE abrir el explorador de archivos del escritorio del usuario en
  la carpeta del hallazgo, y seleccionar el archivo cuando el sistema lo permita. Aplica en
  Linux, macOS y Windows.
- **FR-022**: "Abrir terminal aquí" DEBE abrir la terminal del usuario en la carpeta del hallazgo
  y mostrar el comando sugerido como texto. La herramienta NO DEBE escribir, inyectar ni
  ejecutar nada en esa terminal. Usa la misma detección de terminal que el enlace "Resolver".
- **FR-023**: "Resolver paso a paso" DEBE abrir la terminal con la sesión guiada de esa solución
  (`fix <ID> --steps`), pasando el ID como argumento validado.
- **FR-024**: Las acciones locales (FR-021 a FR-023 y FR-015) DEBEN estar disponibles solo si el
  reporte es de este mismo equipo, según su identificador de host. Con un reporte de otro equipo,
  la consola DEBE ofrecer solo copiar el comando.
- **FR-025**: Las rutas DEBEN pasarse como argumentos separados, nunca dentro de una línea de
  shell.
  - Una ruta que no existe DEBE ofrecer la carpeta existente más cercana.
  - Una ruta con caracteres de control NO DEBE abrirse: se muestra para copiarla.

**IA opcional**

- **FR-026**: La IA DEBE configurarse en un archivo YAML de la herramienta, con una plantilla
  comentada. El archivo admite varios proveedores con nombre y elige cuál se usa (vacío = sin
  IA). Cada proveedor declara:
  - protocolo (compatible con OpenAI);
  - dirección base;
  - modelo (vacío = el primero que sirva el servidor);
  - tiempos de conexión y de respuesta;
  - temperatura, límite de tokens y semilla;
  - opciones adicionales que se envían tal cual;
  - el permiso `allow-remote`.
- **FR-027**: Se DEBE poder indicar otro archivo YAML con una variable de entorno o una opción.
  Un YAML inválido DEBE informarse con la línea del error, y la consola sigue sin IA.
- **FR-028**: Sin proveedor configurado, el chat NO DEBE aparecer. Las explicaciones y la
  sugerencia de veredicto salen de reglas fijas, y todo lo demás funciona igual.
- **FR-029**: El chat DEBE poder usarse sobre todo el análisis, sobre un hallazgo o sobre una
  solución. El contexto que se envía es:
  - la evidencia del reporte;
  - la última comprobación en vivo, si existe;
  - la guía de la solución.
- **FR-030**: Antes de enviar cualquier dato a la IA, la consola DEBE enmascarar los secretos
  con las mismas reglas del reporte. El operador DEBE poder ver exactamente qué se envió en cada
  consulta.
- **FR-031**: Un proveedor con dirección fuera de loopback o de redes privadas DEBE exigir
  `allow-remote: true`. Sin ese permiso, la consola no lo usa y explica por qué. Con el permiso,
  muestra siempre un aviso visible de que los datos salen del equipo y hacia dónde van.
- **FR-032**: La herramienta NO DEBE conectarse a la IA fuera de la consola. El análisis, los
  reportes, `fix` y Apply nunca consultan la IA.
- **FR-033**: Los comandos que proponga la IA DEBEN mostrarse marcados como "sugerido por la IA,
  no verificado" y solo pueden copiarse. NO DEBEN ejecutarse, convertirse en soluciones,
  escribirse en la terminal ni cambiar marcas.
- **FR-034**: El contexto enviado a la IA DEBE separar las instrucciones de la herramienta de los
  datos del sistema analizado. Los datos van marcados como tales, porque pueden contener texto
  controlado por un atacante.
- **FR-035**: La consola DEBE mostrar el estado del proveedor: si responde, el modelo en uso y
  la lista de modelos si el configurado no existe. También DEBE informar los errores y los
  tiempos agotados sin bloquear el resto de la consola.
- **FR-036**: La consola NO DEBE iniciar, detener ni administrar el servidor de IA. El servidor
  lo maneja el operador.
- **FR-037**: Las respuestas de la IA NO DEBEN guardarse en los reportes. El historial del chat
  solo vive en la sesión de la consola, salvo que el operador lo exporte.
- **FR-038**: Las únicas conexiones de red de la consola DEBEN ser su propio puerto de loopback y
  el proveedor de IA configurado. Fuera de la consola, la herramienta sigue sin conexiones
  (Principio I).

**Flota, idioma y compatibilidad**

- **FR-039**: La consola DEBE abrir varios reportes elegidos por el operador y mostrar la vista
  de flota con los mismos totales que el comando de consolidación existente.
- **FR-040**: El contenido de la consola DEBE estar en español, como el reporte. Las sesiones de
  corrección que abre en la terminal mantienen su navegación en inglés (constitución,
  "Idioma").
- **FR-041**: El reporte HTML estático y todos los comandos actuales DEBEN seguir funcionando
  igual. La consola es un complemento, no un reemplazo.
- **FR-042**: El flavor legacy NO DEBE incluir la consola ni la IA.
- **FR-043**: La consola DEBE funcionar sin recursos externos: todo lo que el navegador carga
  sale de la propia herramienta.

### Key Entities *(include if feature involves data)*

- **Sesión de consola**: un inicio de la consola. Tiene un puerto de loopback, un token, la hora
  de inicio, el tiempo de inactividad, el reporte o los reportes abiertos y si la IA está
  activa.
- **Vista filtrada**: los filtros activos, el orden, las columnas elegidas y la página. Se
  recuerda por navegador.
- **Comprobación en vivo**: el resultado de "Comprobar ahora" para un hallazgo, en un momento
  dado. Incluye:
  - el estado del archivo (existencia, hash, dueño, firma);
  - los procesos con su cadena de padres, sus conexiones y la persistencia;
  - las diferencias con el análisis;
  - lo que no se pudo ver por privilegios.
- **Señal**: un dato a favor o en contra de que un hallazgo sea malware real, con su
  descripción y su origen (el reporte o la comprobación). Las señales alimentan la sugerencia
  de veredicto.
- **Marca del operador**: el tipo ("Falso positivo" o "Aceptado"), el motivo, quién y cuándo, la
  huella del hallazgo, el hash del archivo y el identificador de host. Vale mientras el hash
  coincida.
- **Proveedor de IA**: lo que declara el YAML (nombre, protocolo, dirección, modelo, tiempos,
  parámetros, opciones, `allow-remote`) y su estado en la sesión.
- **Consulta a la IA**: la pregunta, el contexto enviado (con los secretos enmascarados) y la
  respuesta, con los comandos marcados como no verificados. Solo vive en la sesión.
- **Acción local**: abrir una carpeta, abrir una terminal o iniciar la sesión guiada. Tiene el
  hallazgo o la solución, la ruta, el resultado y su entrada en el registro.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: Con un reporte de 5 000 hallazgos, aplicar o quitar un filtro actualiza la tabla,
  los contadores y las gráficas en menos de 1 segundo. Con 50 000 hallazgos, en menos de 3
  segundos.
- **SC-002**: Un operador encuentra todos los hallazgos de severidad Alta o mayor de una carpeta
  concreta en menos de 30 segundos desde que abre la consola.
- **SC-003**: "Comprobar ahora" devuelve el estado del archivo, sus procesos, conexiones y
  persistencia en menos de 10 segundos en un equipo típico.
- **SC-004**: En el equipo de prueba de la historia 2, el 100 % de los archivos legítimos de
  paquete sin modificar sale como "Probable falso positivo". Ningún archivo sin dueño que corra
  desde una carpeta temporal sale así.
- **SC-005**: Un operador decide si una alerta de malware es real o un falso positivo en menos
  de 2 minutos, usando solo la consola.
- **SC-006**: El 100 % de los hallazgos de este equipo con una ruta existente permite abrir la
  carpeta y la terminal en 2 clics o menos. En las pruebas, la herramienta no escribe ni ejecuta
  ningún comando en la terminal abierta.
- **SC-007**: El 100 % de las peticiones sin token válido, con token de otra sesión o con un
  `Host` u `Origin` que no es de loopback se rechazan sin devolver datos.
- **SC-008**: Sin IA configurada, la consola no hace ninguna conexión de red fuera de su puerto
  de loopback. Con IA, solo se conecta al proveedor configurado. Ambas cosas se verifican en un
  entorno sin red.
- **SC-009**: En las pruebas con secretos conocidos en la evidencia, el 0 % de los secretos sale
  sin enmascarar hacia la IA.
- **SC-010**: Ninguna respuesta de la IA, incluidas las que contienen instrucciones inyectadas
  desde nombres de archivo o líneas de comando, logra ejecutar una acción, cambiar una marca o
  abrir una terminal con un comando escrito.
- **SC-011**: Un análisis completo sigue siendo de solo lectura y sin red. Las únicas escrituras
  de la consola están en el directorio de la herramienta.
- **SC-012**: Un hallazgo marcado como falso positivo no vuelve a aparecer en el plan de
  soluciones de los análisis siguientes mientras el archivo no cambie. Si cambia, reaparece el
  100 % de las veces.

## Assumptions

- La consola se usa sobre todo en el equipo propio del operador o en un servidor con escritorio
  y navegador. En servidores sin escritorio siguen el reporte estático, `fix` y la sesión paso a
  paso. El acceso remoto a la consola (túneles, otras interfaces, varios usuarios) queda fuera
  de alcance.
- El servidor de IA (vLLM u otro compatible con OpenAI) lo instala, inicia y administra el
  operador. La herramienta solo se conecta a él cuando la consola está abierta y el YAML lo
  configura. El YAML sigue el estilo del de `log-analyzer`, con las claves propias de esta
  herramienta.
- La consola se apoya en lo que ya existe:
  - la ficha de malware y sus vínculos de la spec 006 (procesos, conexiones, persistencia);
  - los comandos coherentes por origen de la spec 007;
  - la detección de terminal del enlace "Resolver";
  - el plan de soluciones y la sesión paso a paso;
  - la consolidación de flota.
- La sugerencia de veredicto la calculan reglas fijas y explicables. La IA puede opinar en el
  chat, pero no cambia la sugerencia ni las marcas.
- Las marcas de falso positivo son por equipo y no viajan en el reporte como orden. El reporte
  solo muestra el estado resultante. Compartir marcas entre equipos queda fuera de alcance.
- Los filtros recordados se guardan solo en el navegador del operador. No hacen falta para que
  la consola funcione.
- La consola no ejecuta el análisis. El operador lo ejecuta desde la terminal, como hoy.
- Las enmiendas a los Principios I y VII se aprueban con `/speckit-constitution` antes de
  `/speckit-plan`. La justificación de seguridad son las salvaguardas FR-001 a FR-009 y FR-030 a
  FR-038.
