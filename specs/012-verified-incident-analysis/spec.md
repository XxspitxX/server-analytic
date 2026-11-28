# Feature Specification: Verificación de incidentes — soluciones reales, no adivinadas

**Feature Branch**: `012-verified-incident-analysis`

**Created**: 2026-11-26

**Status**: Draft

**Input**: User description: "Quiero profundizar y verificar el análisis de incidentes para dar soluciones REALES, no adivinadas, dentro de la constitución (offline, solo lectura, sin IA en los 200 servidores; el enriquecimiento ocurre al construir la base .sadb, que se copia offline). (1) Malware: confirmar con más certeza si algo es realmente malware/virus y separar con fuerza lo confirmado de lo heurístico, reduciendo falsos positivos. (2) Dependencias/paquetes: verificar que la vulnerabilidad realmente aplica a la versión instalada y que existe una actualización REAL y utilizable para la plataforma/distribución, indicando cuándo NO hay fix real. (3) Que cada incidente diga con honestidad su nivel de confianza y evidencia."

## Contexto y límites (leer primero)

Hoy la herramienta **no adivina**: las versiones corregidas salen de datos reales (OSV + avisos de
distros) y los comandos de corrección de **plantillas versionadas embebidas**; el malware se detecta por
hash (MalwareBazaar), reglas YARA y heurísticas. Pero hay tres huecos que hacen que **parezca** que
adivina: (a) heurísticas de malware que marcan cosas que no son malware real; (b) vulnerabilidades de
dependencia marcadas donde el fix **no existe o no aplica** a la plataforma del operador, o donde el
rango afectado **no corresponde** a la versión instalada; (c) falta de una señal honesta de **cuánta
confianza** y **qué evidencia** respalda cada incidente.

Dos límites duros enmarcan esta feature:

1. **Constitución (NO NEGOCIABLE).** El análisis en los 200 servidores es **offline, de solo lectura y
   sin IA** (Principios I/III; sin consultas a internet en vivo). Toda verificación en el servidor usa
   datos que ya vienen en la base `.sadb` firmada. El **enriquecimiento con internet ocurre solo al
   construir la base** (en la estación), que luego se copia offline.
2. **Soluciones solo de plantillas versionadas** (Principio III): la verificación puede decidir si una
   solución aplica o existe, pero **no inventa** comandos nuevos ni los toma de datos descargados.

En una frase: **confirmar antes de afirmar — decir qué tan seguros estamos y por qué, y no recomendar
un fix que no existe o no aplica.**

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Malware confirmado vs. sospechoso, con menos ruido (Priority: P1)

El operador quiere confiar en que un hallazgo de malware **es** malware. Para cada incidente de malware,
la herramienta corrobora las señales disponibles offline (hash en lista conocida, coincidencia YARA,
múltiples motores/indicadores) y clasifica el incidente como **confirmado** (evidencia fuerte, p. ej.
hash conocido o firma) o **sospechoso/heurístico** (una sola señal débil). Los sospechosos no se
presentan con el mismo peso que los confirmados y, por defecto, no inflan el conteo de amenazas como si
el servidor estuviera comprometido.

**Why this priority**: Es la queja directa ("me tira muchos errores de malware como si estuviera en la
mierda"). Confiar en la detección de malware es lo que hace o rompe la herramienta.

**Independent Test**: Sembrar un archivo con hash de malware conocido (confirmado) y otro que solo
dispara una heurística débil (sospechoso); confirmar que el primero sale como confirmado con su
evidencia y el segundo como sospechoso, claramente separados, y que un archivo legítimo no sale como
amenaza.

**Acceptance Scenarios**:

1. **Given** un archivo cuyo hash está en la lista de malware conocido, **When** corre el análisis,
   **Then** el incidente se marca **confirmado** con su evidencia (qué lo confirma: hash/firma).
2. **Given** un archivo que solo coincide con una heurística débil, **When** corre el análisis,
   **Then** se marca **sospechoso/heurístico**, separado de lo confirmado y sin tono de amenaza
   confirmada.
3. **Given** varias señales sobre el mismo archivo (hash + YARA), **When** corre el análisis, **Then**
   la confianza sube y la evidencia lista todas las señales que lo respaldan.

---

### User Story 2 - La vulnerabilidad de dependencia aplica de verdad (Priority: P1)

El operador quiere que, antes de que le digan "actualiza X por el CVE Y", la herramienta haya
**verificado** que la versión instalada realmente cae dentro del rango afectado (no un falso positivo de
comparación de versiones), y que la coincidencia sea del componente correcto (mismo ecosistema/nombre).
Un hallazgo de dependencia solo se afirma cuando la versión instalada está, de verdad, en el rango
vulnerable publicado.

**Why this priority**: Un falso positivo de versión destruye la confianza tanto como un falso negativo:
el operador pierde tiempo "arreglando" lo que no estaba roto.

**Independent Test**: Con un componente cuya versión instalada está dentro del rango afectado, confirmar
que se reporta; con una versión fuera del rango (ya parcheada o anterior al introducido), confirmar que
**no** se reporta.

**Acceptance Scenarios**:

1. **Given** un componente en una versión dentro del rango afectado por un aviso, **When** corre el
   análisis, **Then** se reporta la vulnerabilidad.
2. **Given** el mismo componente en una versión ya corregida (fuera del rango), **When** corre el
   análisis, **Then** **no** se reporta esa vulnerabilidad.
3. **Given** una coincidencia de nombre que no es el mismo ecosistema/componente, **When** corre el
   análisis, **Then** **no** se afirma la vulnerabilidad (no hay falso positivo por nombre).

---

### User Story 3 - Solo recomendar un fix que exista y se pueda aplicar (Priority: P1)

El operador quiere que, cuando la herramienta dice "actualiza a la versión Z", esa versión **exista de
verdad y sea utilizable** para su plataforma/distribución; y cuando **no** haya un fix real disponible,
que lo diga con honestidad ("no hay versión corregida aún", "la corregida requiere un sistema más
nuevo"), en vez de dar un comando que no funciona.

**Why this priority**: Recomendar un fix inexistente o inaplicable es "adivinar". El valor está en no
mandar al operador a una pared.

**Independent Test**: Para un hallazgo con versión corregida publicada y disponible para la distribución,
confirmar que se recomienda con esa versión; para uno sin fix real (sin versión corregida, o corregida
solo en una plataforma distinta), confirmar que el reporte lo indica claramente y no da un comando de
actualización falso.

**Acceptance Scenarios**:

1. **Given** una vulnerabilidad con versión corregida publicada y aplicable a la distribución detectada,
   **When** corre el análisis, **Then** la solución recomienda esa versión real.
2. **Given** una vulnerabilidad sin versión corregida publicada, **When** corre el análisis, **Then** el
   hallazgo indica "sin fix disponible todavía" y ofrece mitigación o vigilancia en vez de un comando de
   actualización inventado.
3. **Given** una versión corregida que no es utilizable en la plataforma del operador, **When** corre el
   análisis, **Then** se indica esa limitación y no se presenta como aplicable.

---

### User Story 4 - Cada incidente dice su confianza y su evidencia (Priority: P2)

El operador quiere, para cualquier incidente (malware o vulnerabilidad), un **nivel de confianza
honesto** y la **evidencia** que lo respalda: qué señal lo detectó, de qué fuente, y qué tan fuerte es.
Así puede confiar —o descartar con criterio— sin tener que adivinar él.

**Why this priority**: La confianza del operador en la herramienta depende de la transparencia: ver *por
qué* se afirma algo convierte "parece que adivina" en "entiendo en qué se basa".

**Independent Test**: Tomar varios incidentes y confirmar que cada uno expone su nivel de confianza y la
evidencia (señal, fuente, fuerza), de forma consistente entre malware y vulnerabilidades.

**Acceptance Scenarios**:

1. **Given** cualquier incidente, **When** el operador abre su detalle, **Then** ve su nivel de confianza
   y la evidencia concreta que lo respalda (señal + fuente).
2. **Given** un incidente de baja confianza, **When** el operador lo revisa, **Then** entiende por qué es
   bajo y qué haría falta para confirmarlo.

### Edge Cases

- **Base sin la señal necesaria**: si la base offline no trae el dato para verificar (p. ej. no hay info
  de fix), el incidente se reporta con confianza menor y lo dice, en vez de afirmar de más.
- **Versión no comparable**: si la versión instalada no se puede comparar con el rango (formato raro), se
  reporta como "no verificable", nunca como confirmado ni como resuelto en silencio.
- **Hash desconocido**: un archivo sin coincidencia de hash/firma nunca se marca como malware confirmado;
  a lo sumo, sospechoso por heurística.
- **Fix solo en pre-release/dev**: una versión corregida que solo existe como desarrollo se indica como
  tal (no como fix estable utilizable).
- **Sin red en el servidor**: la verificación nunca intenta conectarse; si un dato falta, falta — se
  refleja en la confianza (Principio I).

## Requirements *(mandatory)*

### Functional Requirements

#### Verificación de malware (US1)

- **FR-001**: Cada incidente de malware DEBE clasificarse como **confirmado** (evidencia fuerte: hash en
  lista conocida o coincidencia de firma) o **sospechoso/heurístico** (señal débil o única), con base en
  las señales disponibles offline.
- **FR-002**: Varias señales sobre el mismo objeto (hash + YARA + indicadores) DEBEN **elevar la
  confianza** y la evidencia DEBE listar todas las señales que respaldan el incidente.
- **FR-003**: Los incidentes **sospechosos/heurísticos** NO DEBEN presentarse ni contarse con el mismo
  peso que los confirmados; por defecto no deben dar la impresión de un servidor comprometido.
- **FR-004**: Un archivo sin coincidencia de hash/firma NUNCA DEBE marcarse como malware **confirmado**.

#### Verificación de aplicabilidad de vulnerabilidades (US2)

- **FR-005**: Una vulnerabilidad de paquete/dependencia solo DEBE afirmarse cuando la **versión
  instalada está realmente dentro del rango afectado** publicado (no por coincidencia aproximada).
- **FR-006**: La coincidencia DEBE ser del **mismo componente/ecosistema** (nombre + ecosistema), para
  no afirmar por un nombre que coincide pero es otro paquete.
- **FR-007**: Una versión **ya corregida o fuera del rango** NO DEBE reportarse como vulnerable.
- **FR-008**: Cuando la versión instalada **no es comparable** con el rango, el incidente DEBE marcarse
  como **no verificable** (con su motivo), nunca como confirmado ni descartado en silencio. Los
  hallazgos **no verificables** son **informativos**: se presentan agrupados y de baja prioridad, y
  **no** cuentan como vulnerabilidades confirmadas ni inflan el resumen/conteo de amenazas (coherente
  con SC-006: hacerlos visibles no debe generar ruido alarmista).

#### Fix real y utilizable (US3)

- **FR-009**: Una solución de actualización solo DEBE recomendar una **versión corregida que exista**
  (publicada) y sea **utilizable** para la plataforma/distribución detectada.
- **FR-010**: Cuando **no exista un fix real disponible**, el hallazgo DEBE indicarlo con honestidad y
  ofrecer mitigación o vigilancia, **sin** dar un comando de actualización que no funciona. Además DEBE
  distinguir dos casos distintos, sin confundirlos: **"sin corrección publicada"** (el aviso aplicable
  afirma que no hay versión corregida) frente a **"sin dato de corrección en la base"** (el aviso no
  trae el campo de versión corregida, que puede ser un hueco de datos). El segundo DEBE bajar la
  confianza y decir explícitamente que la herramienta **no pudo determinar** si existe un fix, en vez de
  afirmar que no hay fix.
- **FR-011**: Una versión corregida que solo exista como **pre-release/desarrollo** DEBE marcarse como
  tal y no presentarse como fix estable utilizable.

#### Confianza y evidencia honestas (US4)

- **FR-012**: Cada incidente (malware o vulnerabilidad) DEBE exponer un **nivel de confianza** y la
  **evidencia** que lo respalda: la señal que lo detectó, su fuente y su fuerza.
- **FR-013**: El nivel de confianza y la evidencia DEBEN ser **consistentes** entre tipos de incidente
  (mismo vocabulario de confianza para malware y para vulnerabilidades).
- **FR-014**: Un incidente de **baja confianza** DEBE dejar claro por qué lo es y qué faltaría para
  confirmarlo.

#### Enriquecimiento y límites (toda la feature)

- **FR-015**: Toda la verificación en el servidor DEBE hacerse **offline, de solo lectura y sin IA**, con
  los datos que ya trae la base `.sadb` firmada; NUNCA se consulta internet durante el análisis
  (Principios I/III).
- **FR-016**: El **enriquecimiento con datos reales** (rangos afectados, versiones corregidas, listas de
  malware) se hace **al construir la base** y queda firmado en la `.sadb`; la base DEBE incluir los datos
  necesarios para las verificaciones de FR-005..FR-011. La disponibilidad de "fix real por distribución"
  (FR-009/FR-010) se decide con las **fuentes ya integradas**: OSV + avisos de distro (Debian, Ubuntu,
  RHEL/Rocky/Alma, SUSE, Arch, Amazon, Oracle) + MSRC/KB (Windows). "Hay fix" = existe una versión
  corregida publicada para la distribución detectada; "sin fix" = el aviso aplicable no trae versión
  corregida. No se agregan fuentes nuevas en esta feature.
- **FR-017**: Las soluciones recomendadas siguen saliendo **solo de plantillas versionadas embebidas**
  (Principio III); la verificación decide **si** una solución aplica o existe, pero no inventa comandos
  ni los toma de datos descargados.

### Key Entities *(include if data involved)*

- **Nivel de confianza**: señal honesta por incidente (p. ej. confirmado / probable / sospechoso / no
  verificable), común a malware y vulnerabilidades, derivada de la evidencia disponible.
- **Evidencia de incidente**: las señales que respaldan el incidente (hash conocido, coincidencia YARA,
  rango afectado + versión instalada, fuente del aviso), con su fuerza y origen.
- **Aplicabilidad de vulnerabilidad**: el veredicto de si la versión instalada cae en el rango afectado
  del componente correcto (aplica / no aplica / no verificable).
- **Disponibilidad de fix**: si existe una versión corregida real y utilizable para la plataforma
  detectada (disponible / sin fix / solo dev / no utilizable en esta plataforma).

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: El 100 % de los incidentes de malware quedan etiquetados como **confirmado** o
  **sospechoso/heurístico**, con su evidencia; ningún archivo sin coincidencia de hash/firma aparece como
  confirmado.
- **SC-002**: En un conjunto sembrado, el 100 % de las vulnerabilidades reportadas tienen la versión
  instalada **dentro** del rango afectado del componente correcto; las versiones ya corregidas o de otro
  componente producen **cero** reportes.
- **SC-003**: El 100 % de las soluciones de actualización recomiendan una versión corregida **real y
  utilizable**; cuando no existe fix real, el 100 % de esos hallazgos lo indican sin dar un comando de
  actualización falso.
- **SC-004**: Cada incidente (malware y vulnerabilidad) expone su **nivel de confianza y evidencia** de
  forma consistente y verificable.
- **SC-005**: El análisis completo sigue **offline, de solo lectura y sin IA** en el 100 % de las
  corridas (sin una sola consulta de red durante el scan).
- **SC-006**: Reducción medible de falsos positivos de malware y de vulnerabilidad, verificada así: un
  **conjunto fijo de casos etiquetados** (cada uno marcado como verdadero o falso positivo), sobre el
  que se cuentan los falsos positivos con el comportamiento **previo** y con el **nuevo**; el nuevo DEBE
  tener **estrictamente menos** falsos positivos **sin perder ningún verdadero positivo** del conjunto.
  Los hallazgos `unverifiable` no cuentan como positivos (ni verdaderos ni falsos).

## Assumptions

- **Offline y sin IA en el servidor.** La verificación usa solo lo que trae la `.sadb` firmada; el
  enriquecimiento con internet es al construir la base (en la estación). No hay consultas en vivo ni IA
  en el análisis (constitución).
- **No se adivinan comandos.** Las soluciones siguen saliendo de plantillas versionadas embebidas; esta
  feature mejora **cuándo** se afirma un incidente y **cuándo** una solución aplica/existe, no de dónde
  salen los comandos.
- **"Fix real" = versión corregida publicada y utilizable** en la plataforma/distribución detectada,
  según los datos de la base (OSV + avisos de distro).
- **Confianza honesta por encima de volumen:** preferimos decir "sospechoso, revisa" o "no verificable"
  antes que afirmar de más. No se reduce la detección: cambia cómo se afirma y se prioriza.
- **Se apoya en datos consolidados** (OSV, KEV, EPSS, avisos de distro, MalwareBazaar, YARA) ya
  integrados; cualquier fuente nueva se agrega al builder, offline para el servidor.

## Dependencies

- Base de vulnerabilidades y su builder (specs 001/006; rangos afectados, versiones corregidas, avisos de
  distro, hashes de malware, YARA).
- Detector e inteligencia de malware con su nivel de confianza (spec 006).
- Plan de soluciones y plantillas de remediación versionadas (Constitución IV; specs 003/007).
- Presentación por confianza y marcas del operador (specs 008/010) para mostrar confirmado vs. sospechoso.
- Reconciliación incremental y nuevas clases (specs 009/011) sobre las que se apoya la verificación.

## Out of Scope

- Consultas a internet durante el análisis en los servidores (prohibido por Principio I).
- IA que decida veredictos en el núcleo del análisis (sin IA; la IA sigue asesora y solo en la consola,
  spec 008).
- Inventar o generar comandos de remediación fuera de las plantillas versionadas (Principio III).
- Ejecución/sandbox de archivos sospechosos para "confirmar" malware dinámicamente (sería ejecución;
  Principio III). La confirmación es por señales estáticas conocidas.
- Garantizar cobertura de fix para ecosistemas/distros que la base no incluye todavía.
