# Feature Specification: Barra de progreso y plan de soluciones

**Feature Branch**: `003-progress-fix-plan`

**Created**: 2026-11-20

**Status**: Draft

**Input**: User description: "Quiero mas informacion en el make menu , una barra de porcentaje o de carga , para que sepamos cuanto falta del examinador , ademas de ello quiero tener una funcionalidad despues de generar el reporte , para poder solucionar los problemas , quiero algo potente , que me permita ver las instrucciones que debo hacer, recapitular solucion , puede que me de 100 alertas de malwarer de una sola dependencia y la solucsion sea actualizarla , quiero cosas asi y que se puedan ejecutar en el mismo servidor independiemente le sistema operativo , windows , mac, linux , cualquier distribucion"

## Contexto

Hoy hay dos carencias:

- **Durante el análisis**: el operador ve las incidencias en vivo y el estado de cada área, pero
  no sabe qué porcentaje lleva ni cuánto falta. En un análisis de varios minutos no sabe si
  esperar o volver más tarde.
- **Después del análisis**: el reporte trae un plan de acción y existe un modo guiado que recorre
  los hallazgos **uno por uno**. Cuando una sola causa genera muchos hallazgos (100 alertas de
  malware dentro de una misma dependencia, 40 vulnerabilidades de un mismo paquete), el operador
  recorre 100 entradas para descubrir que la solución es una sola: actualizar esa dependencia.

Lo que se pide es una vista de **soluciones**, no de hallazgos:

- cada solución agrupa todo lo que resuelve;
- dice qué hacer en el sistema operativo detectado y cómo verificarlo;
- después permite recapitular qué quedó resuelto.

Debe funcionar igual en Windows, macOS y cualquier distribución Linux, en el mismo servidor.

## Clarifications

### Session 2026-11-20

- Q: ¿Cómo se "ejecuta en el mismo servidor" dado el Principio III (solo lectura)? → A: Opción B. Hay un modo Apply dentro del plan: una solución a la vez, con vista previa de los comandos, confirmación explícita, verificación automática, registro auditable y desactivable. La constitución se enmendó a la v2.0.0 el 2026-11-20.

- Q: ¿Cómo funciona el botón "Fix" en cada alerta del report.html? (decisión durante la enmienda 2.0.0) → A: El HTML sigue estático, sin servicio local (Principio I). El botón copia el comando de la solución (`sudo ./run.sh fix <FIX-ID>`). Al pegarlo en la terminal del servidor: vista previa → confirmación → aplicación → verificación → re-análisis de lo que se solucionó.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Ver cuánto falta del análisis (Priority: P1)

El operador inicia un análisis (desde la opción 2 del menú o con el script del paquete en un
servidor). En pantalla ve una barra con:

- el porcentaje completado;
- el tiempo transcurrido;
- una estimación del tiempo restante;
- el área que se está revisando.

Las incidencias importantes siguen apareciendo en vivo encima de la barra.

**Why this priority**: es lo primero que ve el operador en cada uno de los 200 servidores. Sin
progreso visible, un análisis de 5 minutos parece colgado y se interrumpe a mano.

**Independent Test**: lanzar un análisis completo y comprobar que:

- la barra avanza de 0 % a 100 % sin retroceder;
- la estimación aparece en los primeros segundos;
- la barra llega a 100 % justo al terminar.

**Acceptance Scenarios**:

1. **Given** un análisis recién iniciado en una terminal interactiva, **When** pasan los primeros
   5 segundos, **Then** se ve la barra con el porcentaje, el tiempo transcurrido y el área en
   curso.
2. **Given** un análisis en curso, **When** se completa cada área, **Then** el porcentaje sube y
   nunca baja.
3. **Given** que ya terminó al menos una cuarta parte del trabajo, **When** el operador mira la
   barra, **Then** ve una estimación del tiempo restante (por ejemplo, "~2 min left").
4. **Given** un análisis sin terminal interactiva (tarea programada o salida redirigida),
   **When** corre, **Then** cada línea de progreso periódica incluye el porcentaje, sin
   caracteres de dibujo de barra.
5. **Given** la opción 1 del menú (preparar el paquete), **When** corre, **Then** además de la
   línea por etapa se ve el avance general ("stage 3 of 6") y el tiempo transcurrido de la etapa
   en curso, que se actualiza mientras trabaja.

---

### User Story 2 - Plan de soluciones agrupadas (Priority: P1)

Al terminar el análisis, el operador abre "Fix problems" (en el menú o en el servidor) y ve una
lista corta de **soluciones**, no de hallazgos. Ejemplo:

```text
 1. Update openssl to 3.0.15            resolves 41 findings (3 critical)
 2. Remove/reinstall package libfoo     resolves 100 malware alerts
 3. Close port 3306 to the outside      resolves 2 findings (1 high)
```

Al elegir una solución ve:

- qué problema resuelve y por qué importa;
- los pasos exactos para el sistema operativo y la distribución detectados;
- el comando para verificar que quedó resuelto;
- la lista de hallazgos que cubre, que se puede desplegar.

**Why this priority**: es el corazón del pedido. Convierte un reporte de cientos de líneas en
una lista de tareas accionable, ordenada por impacto.

**Independent Test**: sobre un servidor de prueba con un paquete que acumula muchas
vulnerabilidades y una dependencia con muchas alertas, verificar que:

- cada una aparece como **una sola** solución, con el número correcto de hallazgos que resuelve;
- las soluciones aparecen ordenadas por impacto.

**Acceptance Scenarios**:

1. **Given** 100 alertas de malware en archivos de una misma dependencia, **When** el operador
   abre el plan, **Then** ve una sola solución para esa dependencia que dice "resolves 100
   findings".
2. **Given** 40 vulnerabilidades del mismo paquete del sistema, **When** abre el plan, **Then** ve
   una sola solución "update <package> to <version>", y la versión indicada es la mínima que
   corrige todas.
3. **Given** el plan, **When** lo mira, **Then** las soluciones están ordenadas primero por la
   peor severidad que resuelven, después por exposición y explotación conocida, y después por la
   cantidad de hallazgos.
4. **Given** una solución elegida en un servidor Windows, macOS o Linux de cualquier familia,
   **When** el operador abre su detalle, **Then** los pasos y el comando de verificación
   corresponden a ese sistema y gestor de paquetes.
5. **Given** un hallazgo sin una solución agrupable, **When** el operador abre el plan, **Then**
   el hallazgo aparece como una solución individual con sus propios pasos. Ningún hallazgo de
   severidad Media o superior queda fuera del plan.
6. **Given** el plan, **When** el operador marca una solución como "done" o "skip", **Then** la
   marca se conserva al cerrar y volver a abrir el plan en ese servidor.

---

### User Story 3 - Aplicar la solución desde la herramienta (Priority: P2)

Desde el detalle de una solución, el operador puede pedir que la herramienta la aplique en ese
mismo servidor, en lugar de copiar y pegar los comandos.

Modo **Apply** (decisión del responsable, ver Clarifications):

- se aplica una solución a la vez y nunca en bloque ni de forma automática;
- antes de ejecutar nada, el operador ve la vista previa de los comandos exactos y confirma de
  forma explícita;
- después se ejecuta la verificación automática;
- todo queda en un registro auditable;
- el modo se puede desactivar.

Lo habilita la constitución v2.0.0 (Principio III, salvaguardas 1-10).

**Why this priority**: acelera mucho la remediación en 200 servidores, pero depende de una
decisión de gobierno. US1 y US2 entregan valor sin ella.

**Independent Test**: en un contenedor de prueba con un paquete desactualizado, aplicar su
solución desde el plan y verificar:

- que se mostró la vista previa;
- que sin confirmación no cambió nada;
- que con confirmación el paquete quedó actualizado;
- que la verificación lo confirmó;
- que el registro tiene la acción completa.

**Acceptance Scenarios**:

1. **Given** una solución elegida, **When** el operador pide aplicarla, **Then** ve primero la
   lista exacta de comandos que se ejecutarán y debe confirmar de forma explícita.
2. **Given** una solución aplicada, **When** termina, **Then** la herramienta ejecuta el comando
   de verificación, vuelve a analizar las áreas afectadas y muestra cuántos de los hallazgos de
   la solución quedaron resueltos.
3. **Given** que un comando de la solución falla, **When** ocurre, **Then** se detiene, muestra el
   error y no continúa con los pasos siguientes de esa solución.
4. **Given** el operador en la vista previa, **When** cancela o no confirma, **Then** no se ejecuta
   ningún comando y el registro anota "cancelled".
5. **Given** el modo Apply desactivado (por opción de la herramienta o por política del
   servidor), **When** el operador abre una solución, **Then** ve las instrucciones y puede
   copiarlas, pero la acción "Apply" no está disponible.
6. **Given** varias soluciones pendientes, **When** el operador usa Apply, **Then** solo se aplica
   la solución elegida. No existe la opción "aplicar todas".
7. **Given** el report.html abierto en el navegador, **When** el operador pulsa "Fix" en una
   alerta o en una solución, **Then** se copia el comando `sudo ./run.sh fix <FIX-ID>` (o el
   equivalente para el binario o para Windows) y la página indica dónde pegarlo. El HTML no
   ejecuta nada por sí mismo.

---

### User Story 4 - Recapitular lo resuelto (Priority: P3)

Después de trabajar en las soluciones y volver a analizar, el operador ve un resumen:

- qué soluciones quedaron resueltas y cuántos hallazgos eliminó cada una;
- cuáles siguen pendientes;
- qué apareció nuevo.

**Why this priority**: cierra el ciclo y da evidencia de avance. La comparación entre análisis
ya existe por hallazgo; aquí se presenta por solución.

**Independent Test**: analizar, aplicar una solución a mano, volver a analizar y comprobar que
el resumen la muestra como resuelta, con el número correcto de hallazgos eliminados.

**Acceptance Scenarios**:

1. **Given** un análisis anterior y uno nuevo en el mismo servidor, **When** el operador abre el
   plan, **Then** ve el recuento "resolved / pending / new" por solución.
2. **Given** una solución marcada como "done" cuyos hallazgos siguen presentes en el nuevo
   análisis, **When** abre el plan, **Then** la solución aparece como "marked done but still
   detected".

---

### Edge Cases

- **Análisis interrumpido**: la barra muestra el porcentaje alcanzado y el plan se puede abrir
  con los hallazgos encontrados hasta ese momento. Avisa que el análisis está incompleto.
- **Áreas que tardan mucho más que otras** (malware en discos grandes): la estimación se ajusta
  con el avance real. Si no se puede estimar con confianza, muestra "estimating…" en lugar de un
  número engañoso.
- **Terminal muy angosta**: la barra se reduce y conserva al menos el porcentaje.
- **Dos soluciones que tocan el mismo paquete**, por ejemplo "update" y "remove": se muestra una
  sola, la de menor impacto que resuelva todo.
- **Hallazgo que requiere reiniciar** (kernel): la solución lo indica de forma explícita.
- **Sin privilegios de administrador**: el plan se puede ver completo. Las soluciones que
  necesitan privilegios lo indican.
- **Binario legacy** en sistemas antiguos: el reporte incluye el plan de soluciones agrupadas.
  La vista interactiva no está disponible.
- **Ningún hallazgo**: el plan dice que no hay nada que corregir.

## Requirements *(mandatory)*

### Functional Requirements

**Progreso del análisis**

- **FR-001**: Durante el análisis en terminal interactiva, la herramienta DEBE mostrar una barra
  con el porcentaje completado, el tiempo transcurrido, una estimación del tiempo restante y el
  área en curso.
- **FR-002**: El porcentaje DEBE crecer de forma monótona y llegar a 100 % solo cuando el
  análisis termina.
- **FR-003**: La estimación del tiempo restante DEBE aparecer cuando haya base suficiente (al
  menos una cuarta parte del trabajo completado). Antes de eso DEBE mostrar "estimating…".
- **FR-004**: Sin terminal interactiva, cada línea periódica de progreso DEBE incluir el
  porcentaje y no DEBE usar caracteres de dibujo.
- **FR-005**: La opción 1 del menú DEBE mostrar el avance general por etapas y el tiempo
  transcurrido de la etapa en curso, actualizado mientras trabaja.
- **FR-006**: Los mensajes del menú relacionados con el progreso DEBEN estar en inglés, igual que
  el resto del menú.

**Plan de soluciones**

- **FR-007**: Al terminar un análisis, la herramienta DEBE construir un plan de soluciones que
  agrupe en una sola solución todos los hallazgos que se resuelven con la misma acción:
  - mismo paquete o dependencia a actualizar;
  - mismo componente a eliminar o reinstalar;
  - mismo archivo de configuración a corregir;
  - mismo puerto o servicio a cerrar.
- **FR-008**: Cada solución DEBE indicar:
  - la acción, en una línea;
  - cuántos hallazgos resuelve, desglosados por severidad;
  - la explicación del riesgo;
  - los pasos exactos para el sistema y la distribución detectados;
  - el comando de verificación;
  - si requiere privilegios o reinicio;
  - la lista de hallazgos que cubre.
- **FR-009**: Para actualizaciones, la versión indicada DEBE ser la mínima que corrige todos los
  hallazgos agrupados.
- **FR-010**: Las soluciones DEBEN ordenarse por:
  1. la peor severidad que resuelven;
  2. la exposición y la explotación conocida;
  3. la cantidad de hallazgos.
- **FR-011**: Todo hallazgo de severidad Media o superior DEBE pertenecer a alguna solución.
- **FR-012**: El plan DEBE poder verse:
  - de forma interactiva en el servidor, desde el menú y desde el paquete, en Windows, macOS y
    Linux de cualquier familia;
  - en el reporte, como una sección "plan de soluciones".
- **FR-013**: El operador DEBE poder marcar cada solución como "done" o "skip". Las marcas DEBEN
  persistir en ese servidor entre sesiones.
- **FR-014**: El menú principal DEBE incluir la nueva acción `3) Fix problems on this machine`.
  El paquete DEBE ofrecer abrir el plan al terminar el análisis.

**Aplicación**

- **FR-015**: La herramienta DEBE ofrecer un modo **Apply** por solución que:
  - muestre antes la lista exacta de comandos;
  - exija una confirmación explícita por solución, escribiendo la confirmación y no solo una
    tecla por defecto;
  - ejecute los pasos en orden y se detenga ante el primer error;
  - ejecute el comando de verificación al terminar e informe el resultado.
- **FR-015a**: Nunca DEBE existir una aplicación en bloque ("aplicar todas") ni automática (sin
  operador presente, en tareas programadas o sin terminal interactiva).
- **FR-015b**: Cada intento de Apply DEBE quedar en un registro de acciones en el directorio de
  la herramienta, con permisos restrictivos. El registro guarda:
  - la solución, la fecha y el usuario;
  - los comandos;
  - la salida resumida;
  - el código de salida;
  - el resultado de la verificación;
  - si el intento se canceló.
- **FR-015c**: El modo Apply DEBE poder desactivarse con una opción de la herramienta. Desactivado
  muestra solo las instrucciones.
- **FR-015d**: El análisis (scan) DEBE seguir siendo de solo lectura. Solo el modo Apply, invocado
  por el operador, puede modificar el sistema.
- **FR-015e**: Después de aplicar, la herramienta DEBE volver a analizar solo las áreas afectadas
  por la solución y reportar cuántos hallazgos de esa solución quedaron resueltos.
- **FR-015f**: Los comandos de Apply DEBEN salir de acciones embebidas en el binario. Los
  parámetros DEBEN validarse contra el inventario y pasarse sin intérprete de shell
  (constitución III, salvaguardas 4 y 5).
- **FR-015g**: Los archivos marcados como malware DEBEN ir a cuarentena en el directorio de la
  herramienta, no borrarse (constitución III, salvaguarda 9).
- **FR-015h**: Cada solución y cada alerta del report.html DEBEN tener un botón "Fix" que copie el
  comando para aplicarla en la terminal. El reporte sigue estático y sin servicios locales.

**Recapitulación**

- **FR-016**: Si existe un análisis anterior del mismo servidor, el plan DEBE mostrar por
  solución si quedó resuelta, sigue pendiente o es nueva.
- **FR-017**: Una solución marcada "done" cuyos hallazgos siguen presentes DEBE señalarse como
  "marked done but still detected".

### Key Entities

- **Solución (Fix)**:
  - una acción única que corrige uno o varios hallazgos;
  - atributos: acción, objetivo (paquete, dependencia, archivo, puerto o servicio), versión
    mínima si aplica, pasos por sistema, verificación, privilegios, reinicio y hallazgos
    cubiertos;
  - estado: pendiente, done, skip, resuelta o "done pero sigue detectada".
- **Plan de soluciones**: la lista ordenada de soluciones de un análisis, con totales por
  severidad y la referencia al análisis anterior para la recapitulación.
- **Progreso del análisis**: el porcentaje completado, el tiempo transcurrido, la estimación
  restante y el área en curso, derivados del trabajo total y el realizado por área.
- **Registro de acciones**: qué solución se aplicó o marcó, cuándo, con qué comandos y con qué
  resultado de verificación.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: En el 100 % de los análisis interactivos, el porcentaje aparece en los primeros 5
  segundos y nunca retrocede.
- **SC-002**: En un análisis de más de 2 minutos, a partir del segundo análisis en el mismo
  servidor (el primero aprende los pesos), la estimación del tiempo restante, desde que aparece,
  se desvía como máximo un 30 % del tiempo real en el 80 % de las mediciones.
- **SC-003**: En un servidor de prueba con 100 alertas de una misma dependencia y 40
  vulnerabilidades de un mismo paquete, el plan las presenta como 2 soluciones, no como 140
  entradas.
- **SC-004**: En los servidores de prueba, el número de entradas que el operador debe revisar
  baja al menos un 70 % frente a la cantidad de hallazgos.
- **SC-005**: Un operador identifica la acción más importante en menos de 30 segundos después de
  abrir el plan.
- **SC-006**: El plan interactivo funciona igual en Windows, macOS y al menos 8 familias de
  distribución Linux, con pasos específicos de cada una.
- **SC-007**: Ningún cambio en el sistema ocurre sin una confirmación explícita del operador
  (verificable revisando el registro de acciones).
- **SC-008**: En el 100 % de las pruebas, un análisis normal no modifica el sistema. Los cambios
  solo ocurren dentro de una sesión Apply confirmada.

## Assumptions

- La barra de progreso estima el trabajo total a partir de lo que cada área sabe de antemano
  (paquetes, archivos, procesos). Si un área no lo sabe, cuenta como una unidad fija.
- Las instrucciones de las soluciones se basan en las plantillas de remediación existentes por
  familia de sistema. Su contenido sigue en español, como el reporte. Las etiquetas del menú y de
  la navegación del plan van en inglés.
- Las marcas "done/skip" y el registro de acciones se guardan en el directorio de datos de la
  herramienta, con los mismos permisos restrictivos que los reportes.
- El binario legacy no tiene vista interactiva. Su reporte incluye el plan de soluciones en texto.
- La agrupación de malware por dependencia usa la ruta del archivo afectado para identificar el
  paquete o la dependencia que lo contiene. Si no se puede atribuir, queda como solución
  individual.
- No se agregan conexiones de red: todo el plan se construye con los datos del análisis y la base
  local (Principio I). Apply ejecuta los comandos de la solución, que pueden usar el gestor de
  paquetes del sistema y sus repositorios. Eso es una acción del sistema operativo pedida por el
  operador, no una conexión de la herramienta.
- **Gobierno**: la constitución v2.0.0 (2026-11-20) habilita el modo Apply con las salvaguardas
  de FR-015 a FR-015g y fija que el HTML es estático (FR-015h).
