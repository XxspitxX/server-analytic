# Feature Specification: Botón "Resolver" en el reporte HTML

**Feature Branch**: `004-html-resolve-button`

**Created**: 2026-11-20

**Status**: Draft

**Input**: User description: "Me gustaria que hubiera un boton en el html para que podamos, darle como resolver , probemos por el momento en linux que funcione"

## Contexto

Hoy, cada solución del `report.html` tiene un botón **Fix** que **copia** un comando. El operador
lo pega en la terminal del servidor y ahí ve la vista previa, confirma y se aplica.

El pedido es que el botón **resuelva**: pulsarlo en el reporte debe iniciar la corrección sin
copiar ni pegar nada. Por ahora, solo en Linux.

Dos reglas de la constitución v2.0.0 condicionan cómo hacerlo:

- **Principio I**: la herramienta NO DEBE abrir puertos de escucha. Los reportes HTML DEBEN ser
  estáticos, y un botón solo puede copiar o mostrar un comando que el operador ejecuta en la
  terminal.
- **Principio III**: Apply exige al operador presente en una terminal interactiva, una solución
  a la vez, una vista previa y una confirmación escrita.

Un archivo HTML abierto en el navegador no puede ejecutar nada en el equipo por sí solo. Algo
del lado del equipo tiene que recibir el clic.

## Clarifications

### Session 2026-11-20

- Q: ¿Cómo sabe el botón que el reporte es de otro equipo, si los FIX-ID son iguales entre equipos? → A: El enlace lleva el identificador del host del reporte (`?host=<host_id>`). Si no coincide con el equipo donde se pulsa, se niega. Constitución 2.1.1.
- Q: ¿Cómo recibe el equipo el clic del botón "Resolver"? → A: Opción A: un enlace propio de la herramienta (`server-analytic://fix/<FIX-ID>`), registrado en el escritorio Linux con un comando explícito, que abre una terminal nueva con la vista previa y la confirmación de esa solución. Sin puertos, HTML estático, confirmación en la terminal. Requiere una enmienda menor del Principio I (el botón puede abrir la terminal de una solución mediante el enlace registrado) y dejar escrito que registrar el enlace es una acción explícita del operador.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Resolver desde el reporte con un clic (Priority: P1)

El operador abre `report.html` en el mismo equipo Linux que fue analizado, por ejemplo en una
estación o un servidor con escritorio. En una solución pulsa **Resolver**. Sin copiar ni pegar
nada, se abre la vista de esa solución con los comandos exactos. El operador confirma
escribiendo el ID, la herramienta aplica la solución, verifica y vuelve a analizar. El
resultado queda a la vista.

Mecanismo (decisión del responsable, ver Clarifications): **enlace propio de la herramienta**.
El botón abre un enlace `server-analytic://fix/<FIX-ID>`. El escritorio Linux lo entrega a la
herramienta, que abre una **terminal nueva** con la vista previa y la confirmación de esa
solución.

- No se abren puertos.
- El HTML sigue estático.
- La confirmación sigue en la terminal.
- El enlace se registra una vez por equipo, con un comando explícito del operador, y se puede
  quitar.

**Why this priority**: es el pedido completo. El resto de las historias depende de cómo se
reciba el clic.

**Independent Test**: en un Linux con escritorio, generar un reporte con una solución aplicable
(por ejemplo, la cuarentena de un archivo EICAR), pulsar **Resolver** en el navegador y
verificar:

- que se abre la confirmación de esa solución;
- que sin confirmar no cambia nada;
- que con confirmación se aplica, se verifica y el resultado queda registrado.

**Acceptance Scenarios**:

1. **Given** un reporte abierto en el mismo equipo y una solución aplicable, **When** el
   operador pulsa **Resolver**, **Then** se abre la vista previa de esa solución con sus
   comandos exactos, sin pasos intermedios de copiar y pegar.
2. **Given** la vista previa abierta desde el botón, **When** el operador no escribe el ID o
   cancela, **Then** no se ejecuta nada y el intento queda registrado como cancelado.
3. **Given** la confirmación correcta, **When** termina la aplicación, **Then** el operador ve
   la verificación y "Resolved N of M findings", igual que en `run.sh fix`.
4. **Given** una solución que es solo guía, **When** el operador pulsa **Resolver**, **Then**
   ve los pasos para hacerlo a mano y el motivo, sin opción de aplicar.

---

### User Story 1b - Registrar y quitar el enlace (Priority: P1)

Una sola vez por equipo, el operador ejecuta un comando explícito que registra el enlace de la
herramienta en su escritorio Linux. Puede quitarlo con otro comando. La herramienta nunca lo
registra sola.

**Why this priority**: sin el registro el botón no puede abrir nada; y es una modificación del
escritorio del usuario, así que debe ser explícita y reversible.

**Independent Test**: registrar, comprobar que el escritorio asocia el enlace a la herramienta,
quitar el registro y comprobar que la asociación desapareció y que no quedó ningún archivo.

**Acceptance Scenarios**:

1. **Given** un escritorio Linux sin el enlace registrado, **When** el operador ejecuta el comando
   de registro, **Then** el enlace queda asociado a la herramienta solo para ese usuario, y el
   comando muestra qué archivos creó.
2. **Given** el enlace registrado, **When** el operador ejecuta el comando para quitarlo,
   **Then** se borran exactamente los archivos que creó el registro y la asociación desaparece.
3. **Given** un análisis normal, **When** termina, **Then** el enlace no se registró: solo el
   comando explícito lo registra.
4. **Given** un enlace con cualquier forma distinta de `server-analytic://fix/FIX-XXXXXX` (otro
   texto, parámetros extra, caracteres de shell), **When** el escritorio lo entrega, **Then** la
   herramienta lo rechaza sin abrir nada.

---

### User Story 2 - Reporte abierto en otro equipo (Priority: P2)

El operador copia el reporte a su estación y lo abre allí. El botón **no** debe intentar
corregir la estación: la solución pertenece a otro equipo.

**Why this priority**: lo normal en 200 servidores es revisar los reportes en otro equipo. Un
botón que actúe sobre el equipo equivocado sería peligroso.

**Independent Test**: abrir en la estación un reporte generado en un contenedor y pulsar
**Resolver**.

**Acceptance Scenarios**:

1. **Given** un reporte de otro equipo (distinto identificador de host), **When** el operador
   pulsa **Resolver**, **Then** la herramienta se niega a aplicar ("this report belongs to
   <host>") y muestra el comando para ejecutar en ese servidor.

---

### User Story 3 - Equipos sin escritorio (Priority: P3)

En los servidores sin entorno gráfico, que son la mayoría, el botón sigue funcionando como
hoy: copia el comando para pegarlo en la terminal.

**Why this priority**: mantiene el uso actual en la flota y evita que el botón quede roto donde
no hay escritorio.

**Independent Test**: abrir el reporte en un equipo donde el mecanismo de US1 no está
disponible y verificar que el botón copia el comando y explica cómo usarlo.

**Acceptance Scenarios**:

1. **Given** un equipo sin el mecanismo de US1, **When** el operador pulsa **Resolver**,
   **Then** se copia el comando y la página muestra cómo ejecutarlo.

---

### Edge Cases

- **Doble clic o clics repetidos**: nunca se abren dos aplicaciones de la misma solución a la
  vez. La segunda se rechaza mientras la primera está abierta.
- **Reporte viejo**: si la solución ya no existe en el último análisis (porque se resolvió), se
  avisa y no se aplica nada.
- **Página web maliciosa que imita el botón**: cualquier intento llega solo a la vista previa y
  exige la confirmación escrita. Ningún clic aplica nada por sí solo.
- **Apply deshabilitado** (archivo `no-apply` o política del servidor): el botón muestra que
  está deshabilitado y los pasos manuales.
- **Sin privilegios de administrador**: se indica cómo repetir con privilegios. No se aplica
  nada.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: Cada solución del `report.html` DEBE tener un botón **Resolver** (reemplaza la
  etiqueta "Fix").
- **FR-002**: En Linux con escritorio, pulsar **Resolver** DEBE llevar al operador a la vista
  previa de esa solución, sin copiar ni pegar, según el mecanismo que se decida en la
  aclaración de US1.
- **FR-003**: Ningún clic DEBE aplicar una solución por sí solo. Siguen vigentes las
  salvaguardas del Principio III: vista previa, confirmación escribiendo el ID, una solución a
  la vez, verificación, re-análisis y registro.
- **FR-004**: La herramienta DEBE negarse a aplicar una solución de un reporte cuyo
  identificador de host no coincide con el del equipo actual.
- **FR-005**: Si el mecanismo de US1 no está disponible, el botón DEBE copiar el comando y
  mostrar cómo ejecutarlo (comportamiento actual).
- **FR-006**: Las soluciones que son solo guía DEBEN abrir sus pasos y su motivo, sin opción de
  aplicar.
- **FR-007**: El mecanismo DEBE respetar las formas de deshabilitar Apply (flag, variable,
  archivo `no-apply` y política del servidor).
- **FR-008**: Esta versión DEBE funcionar y probarse en Linux. macOS y Windows conservan el
  comportamiento de copiar.
- **FR-009**: El botón **Resolver** DEBE abrir el enlace `server-analytic://fix/<FIX-ID>?host=<host_id>`. Si el
  navegador no puede abrirlo (enlace no registrado), DEBE copiar el comando como hoy (FR-005).
- **FR-010**: La herramienta DEBE aceptar solo enlaces con la forma exacta
  `server-analytic://fix/FIX-XXXXXX?host=<host_id>` (6 hexadecimales en mayúsculas y un host de
  64 hexadecimales en minúsculas). Cualquier otra cosa se
  rechaza sin abrir nada. El ID se pasa a la herramienta como argumento validado, nunca dentro
  de una línea de shell.
- **FR-011**: Al recibir un enlace válido, la herramienta DEBE abrir una terminal nueva con la
  vista de esa solución del último análisis, la misma que `fix <FIX-ID>`. Si la solución es
  aplicable, Apply sigue exigiendo la confirmación escrita.
- **FR-012**: El enlace DEBE registrarse solo con un comando explícito del operador, solo para el
  usuario actual (sin tocar la configuración del sistema), y DEBE poder quitarse con otro
  comando, que borra exactamente lo que se creó.
- **FR-013**: Si no hay ninguna terminal gráfica disponible, la herramienta DEBE avisarlo en una
  notificación o en el registro, y no hacer nada más.

### Key Entities

- **Solicitud de resolución**: la solución pedida (ID), el reporte de origen (identificador de
  host y análisis) y el momento. Termina en vista previa, cancelada, aplicada o rechazada, y
  queda en el registro de acciones existente.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: En Linux con escritorio, desde el clic en **Resolver** hasta ver la vista previa
  de la solución pasan menos de 5 segundos y no se escribe ningún comando.
- **SC-002**: En el 100 % de las pruebas, un clic sin confirmación escrita no modifica el
  sistema.
- **SC-003**: En el 100 % de las pruebas con un reporte de otro equipo, no se aplica nada.
- **SC-004**: En equipos sin el mecanismo, el botón sigue entregando el comando correcto.

## Assumptions

- "Probemos por el momento en Linux" significa que la primera versión se valida en un Linux con
  escritorio y navegador (la estación de desarrollo). Los servidores sin escritorio siguen
  copiando el comando.
- La confirmación, la verificación y el registro reutilizan el modo Apply existente (funcionalidad
  003): este pedido cambia cómo se llega a la vista previa, no las salvaguardas.
- El botón actúa siempre sobre el equipo donde se pulsa, por eso FR-004 compara el identificador
  de host del reporte con el del equipo.
- La terminal que se abre es la que el escritorio tenga disponible (la predeterminada del
  sistema o una conocida: GNOME Terminal, Konsole, xfce4-terminal, xterm).
- **Gobierno**: la constitución v2.1.0 habilita el enlace registrado y la v2.1.1 fija su forma
  exacta `server-analytic://fix/<FIX-ID>?host=<host_id>` (2026-11-20).
