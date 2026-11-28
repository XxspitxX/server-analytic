# Feature Specification: Menú simplificado de dos opciones

**Feature Branch**: `002-simplified-menu`

**Created**: 2026-11-19

**Status**: Draft

**Input**: User description: "Siento que hay muchas opciones innecesarias , quiero una sola opcion para iniciar el build y que haga tod el tema de validacion y de key y otra opcion para iniciar el analizis , quiero lo mas simple y poder posible bro"

## Contexto

Hoy el menú principal tiene 17 opciones: compilar por partes, validar por partes, construir la base,
armar el paquete, publicar, etc. El responsable solo necesita dos cosas:

1. **Preparar** la herramienta para llevarla a los servidores.
2. **Analizar** un equipo.

Los pasos intermedios (llaves de firma, validaciones de seguridad, compilación por plataforma,
base de vulnerabilidades, checksums) no le aportan decisiones: deben ocurrir solos, en el orden
correcto, y detenerse si algo no es seguro.

## Clarifications

### Session 2026-11-19

- Q: ¿En qué idioma se muestran las opciones del menú? → A: En inglés (`1) Build package for servers`, `2) Scan this machine`, `0) Exit`).
- Q: Además de las etiquetas del menú, ¿qué más debe quedar en inglés? → A: Todo lo que muestran las opciones 1 y 2 (resumen, errores, avisos) y los scripts e instrucciones del zip. Los reportes, el modo guiado y la documentación siguen en español.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Preparar el paquete con una sola opción (Priority: P1)

El responsable abre el menú en su equipo de desarrollo, elige "Build package for servers" y
espera. Sin más preguntas, la herramienta:

1. crea las llaves de firma si no existen;
2. ejecuta todas las validaciones de seguridad y calidad;
3. compila para todos los sistemas, incluidos los antiguos;
4. actualiza la base de vulnerabilidades si está vieja y la firma;
5. arma el zip final.

Al terminar ve un resumen corto: qué pasó, qué faltó (si algo) y dónde está el zip.

**Why this priority**: es el paso del que dependen los 200 servidores. Hoy exige conocer el orden
de 6 a 8 opciones distintas y entender qué son las llaves; si se salta una validación, se
distribuye algo no verificado.

**Independent Test**: en un clon limpio del proyecto (sin llaves, sin binarios, sin base), elegir
la opción 1 y verificar que se obtiene un zip funcional, que las validaciones se ejecutaron y que
el resumen lo dice. Después, sembrar una falla de validación y comprobar que no se genera zip.

**Acceptance Scenarios**:

1. **Given** un proyecto sin llaves ni artefactos previos, **When** el responsable elige la opción
   1, **Then** se crean las llaves, pasan todas las validaciones, se genera el zip y el resumen
   indica su ubicación y tamaño, sin pedir ninguna entrada.
2. **Given** llaves y una base de menos de 7 días ya existentes, **When** elige la opción 1,
   **Then** reutiliza ambas (no regenera llaves ni descarga la base) y termina más rápido.
3. **Given** una validación de seguridad que falla (por ejemplo, una vulnerabilidad alcanzable
   sin aceptar o código de red en el escáner), **When** elige la opción 1, **Then** el proceso se
   detiene, no se genera zip nuevo y el resumen dice en lenguaje claro qué falló y qué hacer.
4. **Given** que algunas fuentes de la base no responden, **When** elige la opción 1, **Then** el
   zip se genera igual y el resumen lista las fuentes que faltaron.

---

### User Story 2 - Analizar con una sola opción (Priority: P1)

El responsable elige "Scan this machine". La herramienta prepara lo que haga falta (compila si
es necesario y carga la base firmada), ejecuta el análisis completo con incidencias en vivo y, al
terminar, muestra dónde quedó el reporte.

En los servidores, el equivalente ya existe y se mantiene: descomprimir el zip y ejecutar un solo
script.

**Why this priority**: es el uso diario; debe ser igual de directo que preparar el paquete.

**Independent Test**: en el equipo de desarrollo, elegir la opción 2 y verificar que se genera
`report.html` con incidencias, sin pasos previos manuales.

**Acceptance Scenarios**:

1. **Given** el proyecto sin binario compilado para este equipo, **When** elige la opción 2,
   **Then** se compila solo, se carga la base disponible y se ejecuta el análisis completo.
2. **Given** que el responsable no tiene privilegios de administrador, **When** elige la opción 2,
   **Then** se le avisa que el análisis será parcial y se le indica cómo repetirlo con privilegios,
   y el análisis continúa.
3. **Given** un análisis terminado, **When** vuelve al menú, **Then** ve la ruta del reporte y el
   resumen por severidad.

---

### User Story 3 - Opciones avanzadas fuera de la vista (Priority: P3)

Quien necesite un paso suelto (solo pruebas, solo lint, regenerar un reporte, consolidar flota)
puede seguir invocándolo directamente, pero eso no aparece en el menú principal.

**Why this priority**: la constitución exige que los objetivos individuales sigan disponibles para
automatización; solo dejan de estar a la vista.

**Independent Test**: invocar cada objetivo individual actual sin el menú y verificar que funciona
igual que antes.

**Acceptance Scenarios**:

1. **Given** el menú simplificado, **When** se invoca directamente un objetivo individual (por
   ejemplo, solo pruebas), **Then** funciona como antes.
2. **Given** el menú, **When** el responsable lo abre, **Then** ve exactamente las dos opciones
   más la de salir, y una línea que indica cómo listar las opciones avanzadas.

---

### Edge Cases

- **Falta una herramienta de validación** (por ejemplo, un analizador estático no instalado): se
  instala sola en el equipo de desarrollo. Si no se puede instalar, el proceso se detiene y lo
  explica; no se omite la validación en silencio.
- **Falta el toolchain de los binarios antiguos**: se instala solo, igual que las herramientas
  de validación. Si no se puede, el proceso se detiene y explica cómo instalarlo. Un paquete sin
  binarios antiguos dejaría sin cobertura a los servidores viejos.
- **El triage firmado del flavor legacy caducó** (cambió la traza o las dependencias): el proceso
  se detiene antes de compilar y pide revisar y volver a firmar `legacy/SECURITY-TRIAGE.md`. Es la
  única etapa que exige una persona: la constitución no permite firmarla de forma automática.
- **Sin entorno de contenedores**: las pruebas de integración en contenedores se omiten y el
  resumen lo dice. Las demás validaciones se ejecutan igual.
- **Sin internet al preparar**: si hay una base previa, se usa y el resumen avisa que está
  desactualizada. Si no hay ninguna, el proceso se detiene: no se distribuye un paquete sin base.
- **Interrupción a mitad de camino** (Ctrl+C): no queda un zip a medio armar con el nombre final;
  el zip anterior, si existía, se conserva.
- **Llave privada perdida o reemplazada**: si se generan llaves nuevas, el resumen avisa que los
  zips anteriores siguen funcionando con su propia base, pero que las bases nuevas solo sirven con
  el zip nuevo.
- **Opción inválida en el menú**: se muestra un mensaje breve y se vuelve a pedir.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: El menú principal DEBE mostrar exactamente dos acciones numeradas, más la opción de
  salir, con sus etiquetas en inglés: `1) Build package for servers`, `2) Scan this machine`,
  `0) Exit`.
- **FR-002**: La opción 1 DEBE ejecutar, sin pedir entradas, en este orden:
  1. generar las llaves de firma si no existen;
  2. obtener o actualizar la base de vulnerabilidades y firmarla (va antes de las validaciones
     porque la revisión del flavor legacy necesita el catálogo de explotación activa que trae la
     base);
  3. todas las validaciones (pruebas, análisis estático, vulnerabilidades del código, verificación
     de cero red y validación del flavor legacy);
  4. compilar todas las plataformas, incluidas las antiguas;
  5. armar el zip con checksums firmados.
- **FR-003**: Si cualquier validación de seguridad o calidad falla, la opción 1 DEBE detenerse
  antes de compilar y NO DEBE generar ni reemplazar el zip.
- **FR-004**: La opción 1 DEBE reutilizar las llaves existentes y NO DEBE regenerarlas si ya
  existen.
- **FR-005**: La opción 1 DEBE reutilizar la base existente si tiene menos de 7 días, y
  reconstruirla si es más antigua o no existe.
- **FR-006**: Al terminar, la opción 1 DEBE mostrar un resumen de una pantalla con:
  - el resultado de cada etapa (OK / omitida / falló);
  - las fuentes de la base que faltaron, si las hubo;
  - la ruta y el tamaño del zip;
  - la instrucción de una línea para usarlo en los servidores.
- **FR-007**: El zip DEBE seguir funcionando igual en los servidores: descomprimir y ejecutar un
  único script, sin manejar llaves ni configurar nada.
- **FR-008**: La opción 2 DEBE compilar para el equipo actual si hace falta, cargar la base firmada
  disponible y ejecutar el análisis completo con incidencias en vivo, sin pedir entradas.
- **FR-009**: Al terminar, la opción 2 DEBE mostrar la ruta del reporte y los contadores por
  severidad.
- **FR-010**: Los objetivos individuales existentes DEBEN seguir invocables sin el menú, y DEBE
  existir una forma documentada de listarlos.
- **FR-011**: Cada mensaje de error de las opciones 1 y 2 DEBE decir qué falló y la acción
  concreta para resolverlo, en lenguaje no técnico.
- **FR-013**: Todo el texto que muestran el menú y las opciones 1 y 2 (progreso por etapa,
  resumen, avisos y errores) DEBE estar en inglés. También DEBEN estar en inglés los scripts de
  ejecución y las instrucciones incluidas en el zip, incluidos sus mensajes en pantalla.
- **FR-014**: Los reportes del análisis (HTML, MD, JSON), el modo guiado, las incidencias en vivo
  y la documentación del proyecto NO cambian de idioma en esta funcionalidad: siguen en español.
- **FR-012**: La guía de uso DEBE reducirse a los dos flujos (preparar y analizar). Lo demás pasa
  a una sección de opciones avanzadas.

### Key Entities

- **Paquete**: el zip para los servidores. Contiene binarios para todos los sistemas, la base
  firmada, el script de ejecución y las instrucciones (ambos en inglés) y los checksums.
- **Resumen de preparación**: el resultado por etapa (llaves, validaciones, compilación, base,
  zip), con estado, motivo si falló u omitió, y la acción sugerida.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: El menú principal pasa de 17 acciones a 2.
- **SC-002**: Desde un clon limpio, una persona sin conocimiento de las llaves obtiene un zip
  válido eligiendo una sola opción y sin escribir ninguna entrada adicional.
- **SC-003**: En el 100 % de los casos con una validación fallida sembrada, no se genera zip y el
  resumen identifica la etapa que falló.
- **SC-004**: Una segunda preparación con llaves y base vigentes termina en menos de la mitad del
  tiempo de la primera.
- **SC-005**: El análisis del equipo actual se inicia con una sola opción y entrega el reporte sin
  pasos manuales previos.
- **SC-006**: Todos los objetivos individuales que existían antes siguen funcionando al
  invocarlos directamente.
- **SC-007**: En una corrida completa de las opciones 1 y 2, y del script del zip, no aparece
  ningún mensaje propio en español. Los mensajes de herramientas externas quedan fuera de esta
  medición.

## Assumptions

- La opción 1 se ejecuta en el equipo de desarrollo, que tiene internet para instalar
  herramientas de validación y construir la base. Los servidores siguen sin red.
- "Todas las validaciones" incluye las que ya exige la constitución para un release: pruebas,
  análisis estático, vulnerabilidades del código, cero red y la validación legacy con su triage
  firmado. Las pruebas de integración en contenedores se ejecutan solo si hay entorno de
  contenedores.
- La opción 2 analiza el equipo donde se abre el menú. En los servidores, el script del zip ya es
  la "opción única" y se mantiene.
- La base se considera vigente durante 7 días, el mismo umbral con que el análisis la marca como
  desactualizada.
- Publicar un release firmado, consolidar la flota, regenerar reportes y el modo guiado siguen
  disponibles como objetivos individuales o subcomandos, fuera del menú principal.
- El principio VIII de la constitución se cumple: el menú sigue siendo numerado y los objetivos
  individuales siguen invocables.
