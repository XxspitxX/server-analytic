# Feature Specification: Reporte usable y remediación más detallada

**Feature Branch**: `010-report-ux-remediation`

**Created**: 2026-11-25

**Status**: Draft

**Input**: User description: "Quiero agregar paginados y mejor experiencia, tengo scroll muy largo para acceder a otras opciones. En linux cuando doy a resolver, no hace nada, me manda abrir xdg-open y no hace nada; el tema de resolver es super deficiente. También veo información que no sé si sea falso positivo; me tira muchos errores de malware como si mi servidor estuviera muy mal. No me da comandos más específicos o que me sirvan mejor; quiero una solución más detallada de cada incidente. Las tablas las quiero paginadas, mejor control e interacción en el HTML."

## User Scenarios & Testing *(mandatory)*

### User Story 1 - "Resolver" funciona en Linux (Priority: P1)

El operador abre el reporte HTML en el mismo equipo analizado y pulsa "Resolver" en una solución.
Hoy, en Linux, no pasa nada: el sistema intenta abrir el enlace con el gestor de esquemas y no
ocurre nada visible. El operador espera que, al pulsar "Resolver", se abra la sesión de resolución
paso a paso en una terminal, o —si eso no es posible en ese equipo— que el reporte le muestre de
inmediato el comando exacto para copiar, con una explicación de por qué no se abrió. Nunca debe
"no hacer nada".

**Why this priority**: Es la falla más grave reportada ("no hace nada", "super deficiente"). Sin
esto, toda la promesa de remediación guiada desde el reporte queda rota en Linux.

**Independent Test**: En un equipo Linux, abrir el reporte y pulsar "Resolver": o se abre la sesión
guiada en terminal, o el reporte muestra el comando exacto y el motivo. En ningún caso queda sin
respuesta.

**Acceptance Scenarios**:

1. **Given** el manejador del enlace registrado en este equipo y un reporte de este mismo host,
   **When** el operador pulsa "Resolver", **Then** se abre una terminal con la vista previa de esa
   solución (sesión paso a paso), sin aplicar nada por sí sola.
2. **Given** que el manejador del enlace NO está registrado (o falla), **When** el operador pulsa
   "Resolver", **Then** el reporte muestra el comando exacto para copiar y explica que el enlace no
   está disponible y cómo habilitarlo con un comando explícito.
3. **Given** un reporte que pertenece a otro equipo, **When** el operador pulsa "Resolver", **Then**
   el reporte no intenta abrir nada y muestra el comando para el equipo correcto.

---

### User Story 2 - Tablas paginadas e interactivas en el HTML (Priority: P1)

El operador revisa el reporte y hoy tiene que hacer scroll muy largo para llegar a otras opciones.
Quiere tablas paginadas, con control e interacción: moverse por páginas, buscar/filtrar, ordenar, y
llegar a cualquier acción sin recorrer cientos de filas.

**Why this priority**: El reporte es la interfaz principal del operador. Con cientos o miles de
hallazgos, el scroll infinito lo hace inusable. Paginar y poder filtrar es lo que convierte el
reporte en algo navegable.

**Independent Test**: Abrir un reporte con muchos hallazgos y confirmar que las tablas se muestran
por páginas, que se puede buscar/filtrar/ordenar, y que se llega a cualquier acción con pocas
interacciones y sin scroll interminable.

**Acceptance Scenarios**:

1. **Given** una tabla con más filas que el tamaño de página, **When** el operador abre el reporte,
   **Then** la tabla muestra solo la primera página y controles para avanzar/retroceder e ir a una
   página.
2. **Given** una tabla paginada, **When** el operador escribe en el buscador o aplica un filtro
   (por severidad, dominio o estado), **Then** la tabla muestra solo las filas que coinciden,
   repaginadas.
3. **Given** cualquier tabla, **When** el operador pulsa el encabezado de una columna, **Then** la
   tabla se ordena por esa columna.
4. **Given** un reporte largo, **When** el operador quiere llegar a una sección o acción, **Then**
   puede hacerlo con navegación rápida (índice o saltos), sin recorrer todo el documento.

---

### User Story 3 - Remediación específica y detallada por incidente (Priority: P2)

El operador siente que los comandos no son suficientemente específicos ni útiles. Quiere, para cada
incidente, una solución más detallada: el comando exacto para su sistema y distribución, qué hace,
por qué, y cómo verificar que quedó resuelto, además de poder ver todo el detalle del incidente sin
salir del reporte.

**Why this priority**: La utilidad real de la herramienta es decir exactamente qué hacer. Comandos
genéricos obligan al operador a investigar por su cuenta, que es justo lo que quiere evitar.

**Independent Test**: Tomar varios hallazgos de severidad Media o superior y confirmar que cada uno
expone comandos específicos para el sistema detectado, un comando de verificación y un detalle
ampliable con evidencia, riesgo, pasos y referencias.

**Acceptance Scenarios**:

1. **Given** un hallazgo de severidad Media o superior, **When** el operador abre su detalle,
   **Then** ve comandos concretos y listos para copiar para el sistema/distribución detectados y un
   comando para verificar la corrección.
2. **Given** un incidente en la tabla, **When** el operador lo expande, **Then** ve su evidencia,
   explicación del riesgo, pasos ordenados y referencias, sin salir del reporte.
3. **Given** una solución que agrupa varios hallazgos, **When** el operador la revisa, **Then** ve a
   cuántos incidentes aplica y la versión/acción mínima que los corrige a todos.

---

### User Story 4 - Hallazgos de malware en los que se puede confiar (Priority: P2)

El operador ve muchos "errores" de malware y no sabe si son falsos positivos; el reporte da la
impresión de que el servidor está gravísimo. Quiere distinguir de un vistazo lo confirmado de lo
heurístico, entender por qué se marcó cada cosa, y poder marcar un falso positivo rápido para que
deje de alarmar.

**Why this priority**: La confianza en la herramienta se pierde si parece exagerar. El operador
necesita señales claras de confianza y una forma rápida de descartar lo que no aplica — sin perder
cobertura de detección.

**Independent Test**: En un reporte con hallazgos de malware, confirmar que cada uno muestra su
nivel de confianza y el motivo, que lo heurístico se presenta separado de lo confirmado, y que
marcar un falso positivo toma pocos pasos y lo saca del foco en los análisis siguientes.

**Acceptance Scenarios**:

1. **Given** un hallazgo de malware, **When** el operador lo revisa, **Then** ve un nivel de
   confianza explícito y el motivo concreto por el que se marcó (hash conocido, heurística, ruta,
   firma).
2. **Given** hallazgos de malware heurísticos y confirmados, **When** el operador abre el reporte,
   **Then** los heurísticos (baja confianza) se presentan separados y sin el tono de amenaza
   confirmada, para no dar una impresión alarmista por defecto.
3. **Given** un hallazgo de malware que el operador considera falso positivo, **When** lo marca como
   falso positivo con un motivo, **Then** pasa a Info, sale del plan y se mantiene así en los
   análisis siguientes mientras el archivo no cambie.

### Edge Cases

- **Reporte sin JavaScript disponible**: si el visor no ejecuta scripts, las tablas deben seguir
  siendo legibles (todo el contenido presente), aunque sin paginación ni filtros interactivos.
- **Tabla vacía o con una sola página**: los controles de paginación no estorban (se ocultan o se
  muestran inertes).
- **Enlace "Resolver" sin manejador y sin terminal**: el reporte igual muestra el comando exacto a
  copiar; nunca queda sin acción.
- **Malware de confianza desconocida**: si no se puede establecer confianza, se trata como
  heurístico (baja), nunca como amenaza confirmada.
- **Reporte muy grande**: la paginación y los filtros deben mantener el reporte utilizable con miles
  de hallazgos, sin recursos externos.

## Requirements *(mandatory)*

### Functional Requirements

#### Experiencia del reporte HTML (navegación y tablas)

- **FR-001**: Las tablas del reporte HTML DEBEN paginarse: mostrar una página a la vez con controles
  para avanzar, retroceder e ir a una página concreta, en vez de listar todas las filas de corrido.
- **FR-002**: El operador DEBE poder buscar, filtrar y ordenar las tablas dentro del reporte,
  actualizando la vista sin recargar ni salir del archivo. Los filtros DEBEN incluir, al menos:
  **severidad**, **dominio** y **estado**. "Estado" significa: (a) el estado incremental del hallazgo
  cuando el reporte es de un proyecto re-analizado (`scan --update`, spec 009: abierto / resuelto /
  regresó / nuevo / sin verificar); y (b) si el hallazgo tiene una marca del operador (falso positivo
  o aceptado). Si el reporte no trae estado incremental (análisis normal), el filtro de estado se
  limita a la marca del operador.
- **FR-003**: El reporte DEBE ofrecer navegación rápida (índice o saltos a secciones/acciones) para
  llegar a cualquier opción con pocas interacciones, sin scroll interminable.
- **FR-004**: Toda la interacción del reporte (paginación, filtros, orden, detalle) DEBE ser
  autocontenida, sin recursos externos ni conexiones de red, y DEBE conservar el reporte legible aun
  si el visor no ejecuta scripts (contenido completo presente).

#### "Resolver" en Linux (y en general)

- **FR-005**: Al pulsar "Resolver" en el equipo del reporte, la herramienta DEBE abrir la sesión de
  resolución paso a paso en una terminal para esa solución (sin aplicar nada por sí sola) o, si no es
  posible, DEBE mostrar el comando exacto a copiar. NUNCA debe quedar sin respuesta.
- **FR-006**: Si el manejador del enlace no está registrado o falla en Linux, el reporte DEBE
  informarlo con claridad y ofrecer el comando exacto a copiar y el comando explícito para habilitar
  el manejador; el operador decide registrarlo.
- **FR-007**: La acción "Resolver" DEBE dar retroalimentación visible de lo que ocurrió (se abrió / no
  se pudo abrir y por qué), sin fallar en silencio.
- **FR-008**: Si el reporte pertenece a otro equipo (identificador de host distinto), "Resolver" NO
  DEBE intentar abrir nada y DEBE mostrar el comando para el equipo correcto.

#### Remediación detallada por incidente

- **FR-009**: Cada hallazgo DEBE poder expandirse en el reporte para ver su detalle completo
  (evidencia, explicación del riesgo, pasos ordenados, verificación y referencias) sin salir del
  reporte.
- **FR-010**: Para cada hallazgo de severidad Media o superior, la remediación DEBE incluir comandos
  concretos y listos para copiar, específicos para el sistema y la distribución detectados, y un
  comando o procedimiento de verificación.
- **FR-011**: Cuando no exista un comando específico para el sistema detectado, el reporte DEBE
  indicarlo explícitamente y dar la guía más precisa disponible, en vez de un texto genérico sin
  valor.

#### Confianza en los hallazgos de malware

- **FR-012**: Cada hallazgo de malware DEBE mostrar un nivel de confianza explícito y el motivo
  concreto por el que se marcó (por ejemplo: hash en lista conocida, heurística, ruta sospechosa,
  firma).
- **FR-013**: Los hallazgos de malware heurísticos o de baja confianza DEBEN mostrarse siempre
  (nunca se ocultan), pero claramente etiquetados con su nivel de confianza y motivo, y agrupados en
  una sección separada de las amenazas confirmadas ("Posible / heurístico — revisar" frente a
  "Malware confirmado"), sin el tono de amenaza confirmada. El agrupamiento y el etiquetado quitan la
  impresión alarmista sin esconder nada.
- **FR-014**: El operador DEBE poder marcar un hallazgo de malware como falso positivo (con motivo)
  de forma rápida. Como el reporte HTML es de solo lectura (Principio III), el marcado real se hace
  en la **consola o la CLI** (marcas del operador, spec 008); el reporte **facilita** el marcado:
  identifica el hallazgo y ofrece el comando o el acceso directo para marcarlo, pero no escribe la
  marca por sí mismo. Marcado, el hallazgo pasa a Info, sale del plan y se mantiene así en los
  análisis siguientes mientras el archivo no cambie.
- **FR-015**: La separación o el etiquetado de malware por confianza NO DEBE reducir la cobertura de
  detección: ningún hallazgo se elimina del análisis, solo cambia cómo se presenta y prioriza.

### Key Entities *(include if data involved)*

- **Vista de tabla**: una tabla del reporte con estado de presentación (página actual, tamaño de
  página, filtro/búsqueda activos, orden). No cambia los datos del análisis, solo cómo se ven.
- **Detalle de incidente**: la vista ampliable de un hallazgo con evidencia, riesgo, pasos,
  verificación y referencias, ya presentes en el modelo del hallazgo.
- **Nivel de confianza de malware**: la señal (confirmado / heurístico / desconocido→heurístico) y el
  motivo asociado a cada hallazgo de malware, que guía su presentación y prioridad.
- **Acción de resolución**: el resultado de pulsar "Resolver" (se abrió la sesión guiada / se mostró
  el comando / pertenece a otro equipo), con su retroalimentación al operador.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: En un reporte con muchos hallazgos, el operador llega a cualquier acción de una tabla
  en 2 interacciones o menos (buscar/filtrar/paginar), sin recorrer más de una página de filas.
- **SC-002**: Las tablas se mantienen utilizables y responden en menos de 1 segundo a buscar, filtrar
  u ordenar, incluso con miles de hallazgos, sin recursos externos.
- **SC-003**: En Linux, pulsar "Resolver" produce una acción visible (abre la sesión guiada o muestra
  el comando exacto) en el 100 % de los casos; nunca queda sin respuesta.
- **SC-004**: El 100 % de los hallazgos de severidad Media o superior tienen al menos un comando
  específico para el sistema detectado y un comando de verificación.
- **SC-005**: El operador distingue de un vistazo malware confirmado de heurístico, y marca un falso
  positivo en 2 pasos o menos: el reporte identifica el hallazgo y da el comando/acceso directo, y el
  marcado se completa en la consola o la CLI (solo lectura del reporte, Principio III).
- **SC-006**: El reporte conserva todo su contenido legible aun sin ejecutar scripts (verificable
  desactivando JavaScript en el visor).

## Assumptions

- **El reporte sigue siendo HTML estático y autocontenido** (constitución, Principio I): la
  paginación, los filtros y el detalle ampliable son de lado del cliente, embebidos, sin librerías
  externas ni CDN ni conexiones de red.
- **El análisis sigue siendo de solo lectura** (Principio III): esta feature cambia la presentación y
  la guía, no cómo se detecta ni modifica el sistema.
- **"Resolver" reutiliza el enlace y la sesión paso a paso existentes** (`server-analytic://fix/<ID>?host=<host_id>`
  y `fix <ID> --steps`, specs 004 y 005); el trabajo es que el flujo funcione de verdad en Linux y
  nunca falle en silencio. Registrar el manejador sigue siendo una acción explícita del operador
  (Principio III, integraciones de escritorio).
- **Las marcas del operador ya existen** (spec 008, constitución IV): marcar falso positivo de malware
  se apoya en ellas, no las reemplaza.
- **"Comandos específicos" se basa en el OS/distribución ya detectados** por el análisis; el detalle y
  la verificación salen del modelo de hallazgo y de las plantillas de remediación existentes.
- **Tamaño de página por defecto**: un valor razonable (por ejemplo, decenas de filas) ajustable en la
  vista; no requiere decisión del operador para funcionar.
- **Idioma español** para todo el contenido del reporte y los mensajes (constitución, Restricciones ›
  Idioma).

## Dependencies

- Reporte HTML autocontenido y su generación (specs 001 y 006).
- Enlace "Resolver" del reporte y sesión de resolución paso a paso (specs 004 y 005).
- Detector e inteligencia de malware con su nivel de confianza (spec 006).
- Marcas del operador y consola de análisis (spec 008).
- Plantillas de remediación específicas por sistema (constitución IV; specs 003 y 007).
- Estado incremental de los hallazgos por `scan --update` (spec 009): el filtro por "estado" (FR-002)
  muestra ese estado cuando el reporte es de un proyecto re-analizado; si no lo trae, el filtro de
  estado se limita a la marca del operador.

## Out of Scope

- Cambiar los algoritmos de detección de malware o su cobertura. Esta feature **solo reorganiza la
  presentación** (agrupa por confianza, etiqueta y facilita marcar falsos positivos): la **cantidad**
  de hallazgos de malware no baja: los mismos hallazgos se detectan, solo se ven mejor ordenados y
  menos alarmistas. Afinar el detector para que produzca menos ruido heurístico sería una feature
  aparte.
- Un servicio web o servidor para el reporte: sigue siendo un archivo estático (Principio I).
- Aplicar soluciones automáticamente desde el reporte: "Resolver" sigue abriendo la guía, nunca
  aplica por sí solo (Principio III).
- Integraciones de escritorio en sistemas distintos de Linux dentro de esta feature (el objetivo es
  arreglar Linux; el comportamiento en otros sistemas no empeora).
