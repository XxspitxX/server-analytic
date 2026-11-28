# Feature Specification: Resolución guiada paso a paso en la terminal

**Feature Branch**: `005-step-by-step-resolve`

**Created**: 2026-11-20

**Status**: Draft

**Input**: User description: "Podemos continuar ya se ajusto el constitution". Retoma el pedido
de la enmienda 2.2.0: "Quiero que también haya manera de poder resolver los problemas de manera
intuitiva, ya sea que se inicie el proceso de un terminal para poder solucionar e ir haciendo
los paso a paso".

## Contexto

Hoy cada solución del plan ofrece dos caminos:

- **ver los pasos y copiarlos**, en la guía;
- **aplicarla entera**, con Apply: vista previa de todos los comandos, una confirmación y se
  ejecuta todo seguido.

Falta un camino intermedio, más intuitivo: que la terminal **acompañe** al operador un paso a
la vez. En cada paso explica qué se va a hacer y por qué, deja ejecutarlo, hacerlo a mano,
saltarlo o detenerse, y al final verifica qué quedó resuelto. La constitución v2.2.0 (IV,
"Resolución guiada paso a paso", y III, "Modo paso a paso") ya fija las reglas:

- la herramienta solo ejecuta los pasos respaldados por sus acciones internas;
- los comandos de texto de la guía los ejecuta el operador, nunca la herramienta.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Recorrer una solución paso a paso (Priority: P1)

El operador abre una solución (desde el plan, el menú o el botón **Resolver** del reporte) y
elige **resolver paso a paso**. La terminal muestra el paso 1 de N:

- qué hace;
- por qué hace falta;
- el comando exacto para su sistema;
- si la herramienta puede ejecutarlo o si lo tiene que hacer él.

Elige una opción, ve el resultado y pasa al siguiente. Al terminar, la herramienta verifica la
solución, vuelve a analizar lo afectado y muestra qué quedó resuelto.

**Why this priority**: es el pedido. Convierte la corrección en un recorrido guiado, sin tener
que entender de antemano todos los comandos.

**Independent Test**: en un contenedor de prueba con una solución de varios pasos, recorrerla:

- ejecutar el paso 1;
- hacer a mano el paso 2;
- saltar el paso 3;
- comprobar que se mostró "paso X de N" en cada uno, que solo se ejecutó lo confirmado y que el
  resumen final y el registro reflejan cada decisión.

**Acceptance Scenarios**:

1. **Given** una solución con varios pasos, **When** el operador inicia la sesión paso a paso,
   **Then** primero confirma escribiendo el ID de la solución y luego ve "Step 1 of N" con qué
   hace el paso, por qué y el comando.
2. **Given** un paso que la herramienta puede ejecutar, **When** el operador elige ejecutarlo,
   **Then** debe confirmarlo con una tecla explícita distinta de Enter, ve la salida en vivo y
   el resultado del paso antes de continuar.
3. **Given** un paso que la herramienta no puede ejecutar (un comando de texto de la guía),
   **When** el operador lo ve, **Then** la opción "ejecutar" no está disponible. Solo puede
   hacerlo a mano, saltarlo o detener la sesión.
4. **Given** el último paso terminado o saltado, **When** termina la sesión, **Then** la
   herramienta verifica la solución, vuelve a analizar lo afectado y muestra "Resolved X of Y
   findings" junto con un resumen por paso (ejecutado, hecho a mano o saltado).
5. **Given** cualquier momento de la sesión, **When** el operador elige detener, **Then** la
   sesión termina sin ejecutar nada más y queda registrada como detenida, con los pasos hechos
   hasta ahí.

---

### User Story 2 - Hacer un paso a mano en mi propia shell (Priority: P1)

En un paso que debe hacer él, por ejemplo "reiniciar el servicio" o "revisar este archivo", el
operador elige **hacerlo a mano**. La herramienta le abre su propia shell, con el comando a la
vista y copiado. Él lo ejecuta o lo adapta. Al salir de la shell, la sesión continúa en el paso
siguiente.

**Why this priority**: sin esto, los pasos de guía obligan a salir de la herramienta y volver,
que es justo lo que el pedido quiere evitar. La constitución exige que esos pasos los ejecute
el operador, no la herramienta.

**Independent Test**: en un paso manual, abrir la shell, ejecutar un comando a mano, salir y
verificar que la sesión continúa, que la herramienta no escribió nada en la shell y que el paso
quedó registrado como "hecho a mano".

**Acceptance Scenarios**:

1. **Given** un paso manual, **When** el operador elige hacerlo a mano, **Then** se abre su
   shell con un aviso que muestra el comando y cómo volver (escribir `exit`). El comando queda
   copiado para pegarlo.
2. **Given** la shell abierta, **When** el operador sale, **Then** la sesión pregunta si el paso
   quedó hecho (sí / no, reintentar / saltar) y continúa según la respuesta.
3. **Given** la shell abierta, **When** se observa lo que ocurre en ella, **Then** la
   herramienta no escribió ni ejecutó nada: todo lo que se ejecuta lo teclea el operador.
4. **Given** que no se puede abrir la shell del operador (no hay una shell válida o falla al
   arrancar), **When** el operador elige hacerlo a mano, **Then** se le muestra el comando para
   copiarlo y se le pregunta si quedó hecho. La sesión entera exige terminal interactiva
   (constitución III, S1).

---

### User Story 3 - Fallos durante la sesión (Priority: P2)

Si un paso que ejecuta la herramienta falla, la sesión se detiene en ese paso y el operador
decide: reintentar, hacerlo a mano, saltar o detener.

**Why this priority**: en servidores reales un repositorio caído o un bloqueo del gestor de
paquetes es común. La sesión debe ayudar a recuperarse, no abortar sin explicación.

**Independent Test**: provocar que falle un paso (por ejemplo, el gestor de paquetes bloqueado)
y comprobar que la sesión se detiene, muestra el error y deja elegir. Si se reintenta después de
quitar el bloqueo, el paso termina bien.

**Acceptance Scenarios**:

1. **Given** un paso que falla, **When** termina con error, **Then** la sesión muestra el código
   y las últimas líneas de la salida, y no avanza al siguiente paso por sí sola.
2. **Given** el error mostrado, **When** el operador elige reintentar, **Then** el paso se vuelve
   a ejecutar (pidiendo otra vez su confirmación).

---

### User Story 4 - Iniciar la sesión desde cualquier lado (Priority: P3)

La sesión paso a paso se puede iniciar desde el menú (opción 3), desde el plan de soluciones y
desde el botón **Resolver** del reporte. En el servidor se inicia con un único comando, que el
paquete documenta.

**Why this priority**: la constitución (IV) lo exige. Los tres puntos de entrada ya existen; solo
hay que ofrecer la opción en cada uno.

**Independent Test**: iniciar la sesión desde cada punto de entrada y comprobar que se llega al
paso 1 de la misma solución.

**Acceptance Scenarios**:

1. **Given** el detalle de una solución en el plan, **When** el operador elige "resolve step by
   step", **Then** empieza la sesión de esa solución.
2. **Given** el botón **Resolver** del reporte con el enlace registrado, **When** se abre la
   terminal, **Then** la vista de la solución ofrece la sesión paso a paso además de Apply.
3. **Given** un servidor, **When** el operador ejecuta el comando documentado con el ID de la
   solución, **Then** empieza directamente la sesión paso a paso.

---

### Edge Cases

- **Apply deshabilitado** (archivo `no-apply` o política del servidor): la sesión funciona, pero
  ningún paso se puede ejecutar desde la herramienta. Todos quedan como "hacerlo a mano".
- **Sin privilegios de administrador** y con pasos que los requieren: se avisa al empezar y los
  pasos ejecutables quedan como manuales hasta que se inicie con privilegios.
- **Solución que ya no está en el último análisis**: se avisa y no se inicia la sesión.
- **Interrupción** (Ctrl+C o cierre de la terminal): no se ejecuta ningún paso más. Lo hecho
  queda en el registro y la sesión siguiente empieza de nuevo desde el paso 1, mostrando qué
  pasos se hicieron en la sesión anterior.
- **Paso con impacto** (detener un servicio, reinstalar un paquete esencial, cuarentena de más
  de 10 archivos): antes de confirmarlo se muestra la advertencia de impacto.
- **Binario legacy**: no tiene sesión interactiva. Su reporte sigue mostrando los pasos.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: Toda solución del plan, aplicable o solo guía, DEBE poder recorrerse en una sesión
  de terminal paso a paso (constitución IV).
- **FR-002**: La sesión DEBE mostrar la lista exacta de pasos con sus comandos y, después,
  pedir la confirmación escrita del ID de la solución (constitución III, S3).
- **FR-003**: Para cada paso, la sesión DEBE mostrar:
  - el número ("Step X of N");
  - qué hace y por qué;
  - el comando exacto para el sistema detectado;
  - si la herramienta puede ejecutarlo o si es manual.
- **FR-004**: Las opciones por paso DEBEN ser: ejecutar (solo en pasos ejecutables), hacerlo a
  mano, saltar y detener. Ninguna opción DEBE elegirse por defecto con Enter.
- **FR-005**: La herramienta DEBE ejecutar solo los pasos respaldados por sus acciones internas,
  con una confirmación explícita por paso. Los comandos de texto de la guía NUNCA los ejecuta la
  herramienta (constitución III, "Modo paso a paso").
- **FR-006**: "Hacerlo a mano" DEBE abrir la shell interactiva del propio operador, con el
  comando a la vista y copiado. La herramienta NO DEBE escribir ni ejecutar nada en esa shell.
  Al salir, la sesión DEBE preguntar si el paso quedó hecho.
- **FR-007**: Si un paso ejecutado falla, la sesión DEBE detenerse en ese paso, mostrar el error
  y ofrecer reintentar, hacerlo a mano, saltar o detener.
- **FR-008**: Al terminar (con todos los pasos hechos o saltados), la sesión DEBE ejecutar la
  verificación de la solución, volver a analizar lo afectado y mostrar "Resolved X of Y
  findings" y el resumen por paso.
- **FR-009**: Cada paso (ejecutado, hecho a mano, saltado, fallido) y el cierre de la sesión
  (completada, detenida o interrumpida) DEBEN quedar en el registro de acciones existente.
- **FR-010**: Se DEBEN respetar las formas de deshabilitar Apply y el requisito de privilegios:
  sin Apply o sin privilegios, los pasos ejecutables pasan a ser manuales, con el motivo a la
  vista.
- **FR-011**: La sesión DEBE poder iniciarse desde el detalle de una solución en el plan, desde
  la vista abierta por el botón **Resolver** y con un comando directo con el ID de la solución.
- **FR-012**: La navegación, las opciones y los prompts de la sesión DEBEN estar en inglés
  (constitución 2.2.1, "Idioma"). El título, el riesgo y las descripciones de los pasos, que
  salen de las guías, quedan en español.

### Key Entities

- **Sesión paso a paso**: la solución, la lista ordenada de pasos y su estado. La sesión
  termina como completada, detenida o interrumpida.
- **Paso**:
  - atributos: número, descripción ("qué hace" y "por qué"), comando para el sistema,
    ejecutable o manual, y advertencia de impacto si corresponde;
  - estados: pendiente, ejecutado, hecho a mano, saltado o fallido.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: Un operador completa una solución de 3 o más pasos sin salir de la sesión y sin
  escribir comandos de memoria: en cada paso tiene el comando a la vista.
- **SC-002**: En el 100 % de las pruebas, ningún paso se ejecuta sin la confirmación explícita
  de ese paso, y ningún comando de texto de la guía lo ejecuta la herramienta.
- **SC-003**: En el 100 % de las pruebas con un paso fallido, la sesión no avanza sola y ofrece
  las cuatro opciones.
- **SC-004**: El resumen final y el registro coinciden con las decisiones tomadas en el 100 % de
  las sesiones de prueba.
- **SC-005**: La sesión se puede iniciar desde los 3 puntos de entrada.

## Assumptions

- **Origen de los pasos**:
  - los pasos "qué hace / comando" salen de las plantillas de remediación existentes para la
    familia del sistema (las mismas que muestra la guía);
  - los pasos que la herramienta puede ejecutar son los de sus acciones internas de Apply
    (actualizar o reinstalar paquetes y cuarentena), presentados como pasos individuales;
  - el "por qué" sale del riesgo de la solución y de la descripción del paso.
- **Cuando un paso de guía y una acción interna hacen lo mismo** (por ejemplo, "actualizar el
  paquete"), la sesión muestra un solo paso, ejecutable, con el comando real de la acción.
- **Shell del operador**: la indicada en su entorno, o la shell por defecto del sistema si no
  hay ninguna.
- **Plataforma**: la sesión funciona donde funciona el plan interactivo. La ejecución de pasos
  sigue limitada a las familias verificadas de Apply; en el resto, todos los pasos son manuales.
- No se agregan conexiones de red. Los pasos que usan el gestor de paquetes los pide el
  operador (constitución I).
