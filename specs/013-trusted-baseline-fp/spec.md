# Feature Specification: Reducción de falsos positivos y ruido (baseline de confianza, consolidación, exclusiones, incremental)

**Feature Branch**: `013-trusted-baseline-fp`

**Created**: 2026-11-26

**Status**: Draft

**Input**: User description: "Aún me salen falsos positivos; en Windows hay procesos del sistema que se detectan como malware, y aunque corro los comandos que me da la herramienta, siguen saliendo en el próximo scan. La regla de falsos positivos está mal. ¿Podríamos generar algo con IA en el momento del build (al hacer el ZIP) para tener mejor respuesta? El build puede usar cualquier IA, pero los PCs en el scan NO tienen vLLM ni IA. El build debe ser capaz de tener el proceso de IA sin tener IA en el equipo analizado."

## Resumen del problema

Los componentes legítimos del sistema operativo —sobre todo **procesos de Windows firmados por Microsoft**— se marcan como malware (falsos positivos). Peor: el operador corre los comandos que sugiere el reporte, pero el hallazgo **vuelve a aparecer en el siguiente análisis**, porque no es malware y la heurística lo vuelve a disparar. La causa raíz es que el análisis offline no tiene una forma **determinista y confiable** de saber "esto es un componente legítimo del SO, no lo marques".

La idea del responsable resuelve esto dentro de la constitución: usar **inteligencia (incluida IA) en el momento del BUILD** —donde sí hay internet y recursos— para **curar un baseline de confianza** (componentes conocidos-buenos del SO, verificables por firma de código y catálogos autoritativos), **hornearlo como datos versionados** que viajan en el paquete/base, y que el **escáner offline lo consuma sin IA**. Es el mismo patrón con el que ya se enriquece la base `.sadb`: el trabajo pesado ocurre al construir, el equipo analizado solo lee datos deterministas.

**Evidencia de dos reportes reales (Windows y Linux, 2026-11-26).** El análisis mostró que, más que "procesos del SO como malware", el ruido real es: (1) **duplicación masiva** — el mismo paquete vulnerable reportado cientos de veces (Go `stdlib` ×2447, `System.Security.Cryptography.Xml` ×265, `x/crypto` ×327), una vez por binario/ruta; (2) **directorios de desarrollo/herramientas** disparando FPs — los 59 "malware" de Linux eran todos de `~/.claude/file-history/` (snapshots de código con texto de "reverse shell"), más `testdata`, SDKs y cachés; (3) **auto-detección** — 1361 hallazgos sobre los propios archivos de `server-analytic`; (4) **sin incremental** — los reportes traían `status` vacío (scan sin `--update`), por eso lo ya resuelto reaparece. Por tanto esta feature amplía su alcance de "baseline de confianza" a **reducción de falsos positivos y ruido**: baseline + consolidación + exclusiones de directorios ruidosos + auto-exclusión + incremental por defecto, todo determinista y offline.

## Clarifications

### Session 2026-11-26

- Q: Cuando un componente coincide con el baseline (firma válida del proveedor + ruta canónica), ¿qué hace el escáner con el hallazgo de malware? → A: **Suprimir por completo** (sin hallazgo). La combinación firma Authenticode válida + ruta canónica es muy difícil de falsificar; el reporte queda limpio y la evidencia de por qué se confió queda registrada.
- Q: ¿Qué tanto decide la IA (en el build) qué entra al baseline? → A: **La IA propone, la evidencia decide**. La IA sugiere candidatos y los explica, pero cada entrada se **verifica de forma determinista** (firma válida del proveedor / hash en catálogo autoritativo) antes de embeberse. La IA nunca es la única base ("la IA aconseja, no actúa").
- Q: ¿Cómo manejar el mismo paquete vulnerable reportado en cientos de ubicaciones (Go `stdlib` ×2447, `System.Security.Cryptography.Xml` ×265, `x/crypto` ×327)? → A: **Consolidar** en UN hallazgo por vulnerabilidad + paquete/versión, con la lista de ubicaciones afectadas como evidencia (se corrige una vez, se cuenta una vez).
- Q: ¿Qué hacer con los FPs de malware/dependencias en directorios de desarrollo/herramientas (`~/.claude/file-history` con snapshots, `testdata`, SDKs, cachés, `.git`)? → A: **Excluir** esos directorios de los detectores propensos a FP (heurísticas de malware; escaneo de dependencias de código no desplegado), con una lista de exclusión **determinista** horneada en el build.
- Q: Dado que sin `--update` lo ya resuelto reaparece (los reportes traen `status` vacío), ¿el scan por menú debería reconciliar por defecto? → A: **Sí, incremental por defecto**: lo resuelto no reaparece, el plan muestra solo lo abierto + regresiones; un flag fuerza un scan fresco.
- Q: El escáner se reporta a sí mismo (1361 hallazgos sobre `server-analytic`) y el build no debe generar alertas. ¿Cómo? → A: **Excluir los propios archivos/dependencias empaquetados** de los hallazgos Y **mantener Go + dependencias al día** para que ni el build (govulncheck) ni un auto-scan alerten; una vulnerabilidad real de la herramienta sí se sigue mostrando.
- (Refinamiento `/speckit-analyze`) C1: se exige el **ciclo de corrección end-to-end** — comando correcto ejecutado + re-análisis incremental → `resolved` sin reaparecer (FR-019/SC-011, US6 esc. 4). A1: **re-análisis ≠ regenerar HTML**: `make report` re-dibuja el último análisis; solo re-analizar quita lo resuelto (US6 esc. 5). U1: set semilla de exclusiones enumerado en T006.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Los procesos del sistema firmados dejan de marcarse como malware (Priority: P1)

El operador analiza un Windows Server. Procesos nativos del SO (p. ej. `svchost.exe`, `lsass.exe`, `services.exe`) firmados por Microsoft en sus rutas esperadas **no** aparecen como malware. El reporte queda limpio de ese ruido y el operador confía en lo que sí aparece.

**Why this priority**: es el dolor directo del operador y la causa de que no confíe en la herramienta. Sin esto, el reporte es inusable en Windows.

**Independent Test**: analizar un Windows (o un inventario Windows de prueba) con procesos del sistema firmados; verificar que ninguno de ellos produce un hallazgo de malware, y que un binario NO firmado o en ruta anómala sí se sigue evaluando.

**Acceptance Scenarios**:

1. **Given** un proceso `C:\Windows\System32\svchost.exe` con firma Authenticode válida de Microsoft, **When** se ejecuta el análisis de malware, **Then** no se emite ningún hallazgo de malware para ese proceso.
2. **Given** un binario llamado `svchost.exe` en `C:\Users\x\Temp\` sin firma válida, **When** se analiza, **Then** se sigue evaluando y puede marcarse (la suplantación NO se suprime).
3. **Given** que el equipo analizado no tiene IA ni red, **When** corre el análisis, **Then** la supresión funciona igual (es 100% determinista y offline).

### User Story 2 - Un falso positivo reconocido no reaparece en el próximo scan (Priority: P1)

Cuando la herramienta reconoce un componente como legítimo (por el baseline) o el operador lo marca como falso positivo, **no vuelve a salir** como amenaza en los análisis siguientes del mismo equipo.

**Why this priority**: la queja explícita ("corro los comandos y siguen saliendo"). La verdadera corrección de un falso positivo NO es correr un comando destructivo sobre un proceso del sistema, sino **no volverlo a marcar**.

**Independent Test**: analizar, confirmar que un componente queda suprimido/marcado; re-analizar el mismo equipo y verificar que NO reaparece como amenaza y que el plan no pide "corregirlo".

**Acceptance Scenarios**:

1. **Given** un proceso suprimido por el baseline, **When** se re-analiza el equipo, **Then** sigue sin aparecer como malware (sin acción del operador).
2. **Given** un hallazgo que el operador marcó como falso positivo, **When** se re-analiza, **Then** no reaparece como amenaza mientras el componente no cambie (su marca persiste).
3. **Given** un componente del baseline, **When** se genera el plan de soluciones, **Then** NO se sugiere ningún comando de cuarentena/borrado para él.

### User Story 3 - El baseline se cura en el build (con IA opcional) y es auditable (Priority: P2)

En el momento de construir el paquete/base, un proceso de curación —que **puede** usar IA o cualquier herramienta con internet— amplía y mantiene el baseline de confianza. Cada entrada queda respaldada por **evidencia verificable** (firma válida del proveedor del SO, hash en un catálogo conocido-bueno autoritativo). El reporte muestra **por qué** un componente se consideró de confianza, para que el operador lo audite.

**Why this priority**: es el mecanismo que hace sostenible US1/US2 sin meter IA en el equipo analizado, y mantiene la honestidad (spec 012): nada se suprime "porque sí".

**Independent Test**: correr la curación del baseline en el build; verificar que produce datos versionados, que cada entrada trae su evidencia, y que un análisis offline los usa y muestra el motivo de cada supresión.

**Acceptance Scenarios**:

1. **Given** la curación del build, **When** termina, **Then** emite un baseline **versionado y determinista** (mismos insumos → mismo baseline) embebido/empaquetado para uso offline.
2. **Given** una supresión en el reporte, **When** el operador la revisa, **Then** ve la evidencia que la justifica (p. ej. "firmado por Microsoft Windows; coincide con baseline vX").
3. **Given** una propuesta de la IA sin evidencia verificable, **When** se construye el baseline, **Then** esa entrada NO se incluye (la IA propone; la evidencia decide).

### User Story 4 - El operador puede marcar y promover falsos positivos (Priority: P3)

El operador marca un hallazgo como falso positivo en su equipo; esa marca persiste localmente, y puede exportarse para proponerla como candidata al baseline del próximo build (donde se verifica antes de entrar).

**Why this priority**: cierra el ciclo cuando el baseline aún no cubre un caso real del operador, sin romper el modelo offline.

**Independent Test**: marcar un hallazgo, re-analizar (persiste), exportar la marca y verificar que entra al flujo de curación como candidata (no como confianza automática).

**Acceptance Scenarios**:

1. **Given** un hallazgo marcado por el operador, **When** re-analiza, **Then** no reaparece como amenaza (su marca persiste por equipo).
2. **Given** marcas exportadas, **When** corre la curación del build, **Then** se tratan como **candidatas a verificar**, nunca como confianza automática.

### User Story 5 - Un hallazgo por paquete, sin directorios de desarrollo (Priority: P1)

El mismo paquete vulnerable deja de aparecer cientos de veces: se consolida en un hallazgo con la lista de ubicaciones afectadas. Y los detectores propensos a FP dejan de escanear directorios de desarrollo/herramientas (historial/snapshots, VCS, cachés, SDKs, los archivos propios de la herramienta).

**Why this priority**: es el mayor reductor de ruido según los reportes reales (stdlib ×2447, Xml ×265) y elimina los FPs de malware de `~/.claude/file-history`.

**Independent Test**: analizar un equipo con el mismo paquete vulnerable en muchas rutas; verificar un solo hallazgo con N ubicaciones. Analizar un árbol con `~/.claude/file-history`/`testdata`; verificar que no se emiten hallazgos de malware desde ahí.

**Acceptance Scenarios**:

1. **Given** un paquete vulnerable presente en 300 binarios, **When** se analiza, **Then** se emite **un** hallazgo con las 300 ubicaciones como evidencia, no 300 hallazgos.
2. **Given** un archivo en `~/.claude/file-history/` con texto tipo "reverse shell", **When** corre la heurística de malware, **Then** no se emite hallazgo (directorio excluido).
3. **Given** un binario real desplegado con esa vulnerabilidad fuera de los directorios excluidos, **When** se analiza, **Then** sí se reporta (la exclusión no oculta lo desplegado).

### User Story 6 - Incremental por defecto y sin auto-detección (Priority: P2)

El análisis por menú reconcilia contra la corrida anterior por defecto (lo resuelto no reaparece), y el escáner no se reporta a sí mismo; además el build se mantiene al día para no generar alertas.

**Why this priority**: responde directamente a "lo ya resuelto sigue saliendo" (status vacío = sin `--update`) y a "el build no debe generar alertas".

**Independent Test**: correr dos análisis seguidos por el menú (sin flags); verificar que lo resuelto queda resuelto y no reaparece. Verificar que ningún hallazgo apunta a los archivos propios de `server-analytic`. Correr el build y verificar que la etapa de vulnerabilidades no alerta.

**Acceptance Scenarios**:

1. **Given** un hallazgo resuelto en la corrida previa, **When** se re-analiza por el menú (sin flags), **Then** no reaparece como amenaza.
2. **Given** `server-analytic` presente en el equipo, **When** se analiza, **Then** sus propios archivos/dependencias empaquetados no generan hallazgos.
3. **Given** el build del paquete, **When** corre la verificación de vulnerabilidades, **Then** no alerta mientras Go y las dependencias estén al día; si hubiera una vuln real de la herramienta, sí se muestra.
4. **Given** un hallazgo **real** (no falso positivo) con su comando de corrección, **When** el operador ejecuta el comando correcto y vuelve a analizar, **Then** ese hallazgo queda `resolved` y no reaparece (el comando sirvió de verdad). (C1 — cierra el ciclo "si no, ¿de qué sirven los comandos?")
5. **Given** un reporte ya generado, **When** solo se **regenera el HTML** (`make report`, sin re-analizar), **Then** muestra el estado del último análisis (lo resuelto NO desaparece); **When** en cambio se **re-analiza** (incremental), **Then** sí se regenera el reporte con lo resuelto fuera. (A1 — re-análisis ≠ re-render)

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: El sistema DEBE mantener un **baseline de confianza** de componentes legítimos del SO (procesos/binarios), con los datos necesarios para reconocerlos offline: proveedor/publisher esperado, ruta(s) canónica(s), y hash(es) o identidad de firma conocidos-buenos.
- **FR-002**: El análisis de malware DEBE consultar el baseline y, para un componente que coincida con **firma válida del proveedor del SO + ruta canónica esperada**, **suprimir por completo** el hallazgo de malware de forma determinista (Clarificación Q1: suprimir, no degradar). La evidencia de la supresión se registra igualmente (FR-005).
- **FR-003**: En Windows, la coincidencia DEBE basarse en **verificación de firma Authenticode** (firma válida + publisher esperado, p. ej. Microsoft) y/o hash conocido-bueno, no solo en el nombre del archivo. Un binario con el nombre de un proceso del sistema pero sin firma válida o en ruta anómala NO DEBE suprimirse (no se suprime la suplantación).
- **FR-004**: La supresión DEBE ser **100% offline y sin IA en el equipo analizado** (Principios I y II). Toda la inteligencia (incluida IA) ocurre en el build; el escáner solo lee datos versionados.
- **FR-005**: Cada supresión DEBE registrarse en el reporte con su **evidencia** (qué la justificó) y su confianza, reutilizando el vocabulario de la spec 012 (confirmado/evidencia). El operador DEBE poder ver exactamente por qué algo no se marcó.
- **FR-006**: Un componente cubierto por el baseline NO DEBE reaparecer como amenaza en análisis sucesivos del mismo equipo sin acción del operador (persistencia por baseline).
- **FR-007**: Para un componente del baseline, el plan de soluciones NO DEBE generar comandos de cuarentena, borrado ni acciones destructivas.
- **FR-008**: La curación del baseline en el build DEBE producir datos **versionados y reproducibles** (mismos insumos → mismo baseline), con una versión visible que el reporte pueda citar.
- **FR-009**: La curación PUEDE usar IA u otras herramientas con internet. La IA **solo propone candidatos y los explica**; cada candidato DEBE **verificarse de forma determinista** (firma válida del proveedor del SO, o hash en un catálogo autoritativo conocido-bueno) antes de incluirse. Una entrada cuyo único respaldo sea la afirmación de la IA, sin evidencia verificable, NO DEBE incluirse (Clarificación Q2: la IA propone, la evidencia decide).
- **FR-010**: La supresión NO DEBE ocultar amenazas reales: si un componente coincide parcialmente (p. ej. nombre correcto pero firma inválida, hash desconocido o ruta inesperada), DEBE evaluarse y poder marcarse; el reporte DEBE poder mostrar "coincide con el baseline pero la firma no valida" como señal de riesgo.
- **FR-011**: Las marcas de falso positivo del operador (Principio IV, marcas del operador) DEBEN **persistir entre análisis** del mismo equipo mientras el componente no cambie, en todas las plataformas soportadas (incl. Windows). Corregir esto resuelve "corro el comando y sigue saliendo" cuando se trata de una marca del operador.
- **FR-012**: El operador DEBE poder **exportar** sus marcas de falso positivo para proponerlas como **candidatas** al baseline del próximo build, donde se verifican antes de incluirse (nunca entran como confianza automática).
- **FR-013**: Cuando un detector no pueda verificar la firma en una plataforma (p. ej. sin soporte de Authenticode), DEBE reportarlo como "no evaluado" con su motivo, sin fallar ni suprimir a ciegas (Principio II).
- **FR-014**: El reporte DEBE **consolidar** una misma vulnerabilidad del mismo paquete+versión en **un** hallazgo que liste todas las ubicaciones afectadas como evidencia, en vez de un hallazgo por ubicación. Aplica en particular a `stdlib`/toolchain de Go y a librerías de framework repetidas; los conteos del resumen cuentan la vulnerabilidad una vez.
- **FR-015**: Los detectores propensos a falsos positivos (heurísticas de malware; escaneo de dependencias de código no desplegado) NO DEBEN analizar directorios de desarrollo/herramientas: almacenes de historial/snapshots (p. ej. `~/.claude/file-history`), control de versiones (`.git`), cachés, SDKs, y los archivos propios de la herramienta. La lista de exclusión DEBE ser **determinista y versionada** (horneada en el build), y el reporte DEBE poder indicar qué se excluyó y por qué.
- **FR-016**: El análisis por el menú (y `make analyze`) DEBE ser **incremental por defecto**: reconcilia contra la corrida anterior del mismo equipo, lo resuelto no reaparece, el plan muestra solo lo abierto + regresiones y se registra el progreso. DEBE existir una opción para forzar un análisis fresco.
- **FR-017**: El escáner NO DEBE reportar sus **propios archivos y dependencias empaquetados** como hallazgos (auto-exclusión determinista por identidad del propio binario/paquete), para no detectarse a sí mismo.
- **FR-018**: El proceso de build DEBE **mantener Go y las dependencias al día** de modo que la etapa de verificación de vulnerabilidades (govulncheck) no genere alertas en condiciones normales; si aparece una vulnerabilidad real de la herramienta, DEBE surgir para corregirla (no se silencia).
- **FR-019**: El ciclo de corrección de un hallazgo **real** DEBE cerrarse de punta a punta: un **comando de corrección correcto** (de las plantillas versionadas, spec 007) ejecutado por el operador, seguido de un **re-análisis incremental** (FR-016), DEBE dejar ese hallazgo como `resolved` y no reaparecer. Reutiliza la verificación/reconciliación de spec 009; esta feature exige que sea el comportamiento por defecto y que esté cubierto por una prueba **end-to-end** (responde "si no, ¿de qué sirven los comandos?"). Una simple regeneración del HTML (`make report`) NO cambia el estado: solo el re-análisis lo hace.

### Key Entities

- **Entrada de baseline de confianza**: identifica un componente legítimo del SO. Atributos: plataforma/SO, publisher esperado, ruta(s) canónica(s), hash(es) o identidad de firma conocidos-buenos, versión del baseline y **evidencia** de por qué es de confianza.
- **Evidencia de confianza**: el soporte verificable de una entrada (firma válida del proveedor, catálogo autoritativo, etc.), análogo a `evidence_signals` de la spec 012.
- **Candidata de baseline**: marca de falso positivo exportada por un operador, pendiente de verificación en el build; nunca es confianza hasta verificarse.
- **Marca de falso positivo del operador**: ya existe (Principio IV); esta spec exige que persista correctamente entre análisis en todas las plataformas.
- **Hallazgo consolidado**: una vulnerabilidad para un paquete+versión con la lista de todas las ubicaciones afectadas como evidencia; sustituye los N hallazgos por ubicación.
- **Lista de exclusión**: conjunto determinista y versionado de directorios/identidades excluidos de los detectores propensos a FP (historial/snapshots, VCS, cachés, SDKs y los archivos propios de la herramienta), horneado en el build.

## Success Criteria *(mandatory)*

- **SC-001**: En un Windows representativo, el 100% de los procesos del sistema firmados por Microsoft en rutas canónicas dejan de producir hallazgos de malware.
- **SC-002**: Un binario que **suplanta** a un proceso del sistema (mismo nombre, firma inválida o ruta anómala) sigue detectándose (0% de supresión indebida en el conjunto de prueba de suplantación).
- **SC-003**: Tras reconocer/suprimir o marcar un falso positivo, el re-análisis del mismo equipo NO lo vuelve a mostrar como amenaza en el 100% de los casos del conjunto de prueba.
- **SC-004**: El análisis sigue siendo 100% offline y sin IA en el equipo analizado: cero conexiones de red y cero dependencia de IA durante el scan (verificable con las compuertas de "cero red" existentes).
- **SC-005**: Cada supresión del reporte muestra su evidencia; un revisor puede, sin la herramienta, confirmar manualmente por qué se suprimió (auditable al 100%).
- **SC-006**: La curación del baseline es reproducible: dos builds con los mismos insumos producen el mismo baseline (misma versión/hash).
- **SC-007**: Tras la consolidación, una vulnerabilidad presente en N ubicaciones produce exactamente **1** hallazgo (p. ej. las ~2447 filas de `stdlib` se reducen a un puñado por versión de Go); el total de hallazgos del reporte de Linux de prueba baja drásticamente respecto al actual.
- **SC-008**: El conjunto de prueba con `~/.claude/file-history`, `testdata`, SDKs y cachés produce **0** hallazgos de malware desde esos directorios, mientras que una muestra real desplegada fuera de ellos sí se sigue detectando.
- **SC-009**: Dos análisis consecutivos por el menú (sin flags) sobre el mismo equipo: un hallazgo resuelto entre ambos NO reaparece como amenaza en el segundo (incremental por defecto).
- **SC-010**: En un equipo con `server-analytic` instalado, **0** hallazgos apuntan a sus propios archivos/dependencias empaquetados; y el build en condiciones normales (Go y dependencias al día) termina la verificación de vulnerabilidades **sin alertas**.
- **SC-011**: En el escenario end-to-end, ejecutar el comando de corrección correcto de un hallazgo **real** y re-analizar (incremental) deja ese hallazgo `resolved` y **no reaparece** (0% de reaparición de lo genuinamente corregido); regenerar solo el HTML no altera el estado.

## Assumptions

- El baseline inicial prioriza **Windows** (mayor fuente de falsos positivos por procesos firmados), pero se diseña para cubrir también Linux y macOS (paquetes firmados, binarios de distro conocidos) de forma incremental.
- La base de la confianza en Windows es la **firma de código Authenticode** (verificable offline a partir del binario) más una lista de publishers esperados; los catálogos de hashes conocidos-buenos complementan donde no hay firma.
- "IA en el build" significa cualquier modelo/herramienta disponible en la estación de construcción (con internet), nunca en los 200 servidores. Su salida se trata como propuesta a verificar, igual que la constitución trata la IA opcional de la consola ("la IA aconseja, no actúa").
- Esta spec extiende la 012 (confianza/evidencia por incidente): el baseline es una señal fuerte de "NO es malware", con su evidencia, no una supresión silenciosa.

## Out of Scope

- Ejecutar IA, modelos o vLLM en el equipo analizado (lo prohíben los Principios I y II).
- Suprimir hallazgos que no sean de componentes legítimos verificables (vulnerabilidades reales, secretos, configuraciones inseguras): esta spec es solo para falsos positivos de **componentes de confianza del SO**.
- Generar comandos de remediación desde la IA o desde datos (Principio IV, salvaguarda 4): sin cambios.

## Constitution Alignment

- **Principio I/II (local, sin IA en el análisis)**: respetado — la IA/inteligencia vive en el build; el escáner consume datos versionados offline, como ya hace con la `.sadb`.
- **Principio III (solo lectura)**: la supresión solo evita marcar; no modifica el sistema.
- **Principio IV (remediación de plantillas, marcas del operador)**: sin cambios en remediación; se endurece la persistencia de las marcas del operador.
- **Principio VI/VII (esquema aditivo, datos consolidables, sin fuga de secretos)**: el baseline y la evidencia se agregan de forma aditiva; no se envían datos del equipo a ningún lado.
