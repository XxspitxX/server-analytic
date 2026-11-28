# Feature Specification: Actualización de la base en servidores desplegados

**Feature Branch**: `014-fleet-db-update`

**Created**: 2026-11-26

**Status**: Draft

**Input**: User description: "Mantener la detección (malware, dependencias, vulnerabilidades) ACTUALIZADA en los servidores que ya tienen el build desplegado, sin re-desplegar todo el paquete, operable desde `make menu`, para 'mantenerse en tiempo real'. El análisis sigue 100% offline/solo lectura/sin IA; el enriquecimiento ocurre en el BUILD (con internet) produciendo una base `.sadb` firmada y versionada. La actualización a los servidores es un paso SEPARADO del análisis: refrescar la base en el build y/o instalarla en un servidor/espejo interno, verificando la firma antes de activarla. Operaciones de menú: (1) refrescar la base en el build; (2) actualizar la base de un equipo con una más nueva firmada (reemplazo atómico, rollback si la firma no valida); (3) ver qué tan vieja está la base de cada equipo. NO escaneo activo estilo Nuclei/Ffuf/Amass. Comandos de solución solo de plantillas versionadas."

## Resumen del problema

La detección solo es tan buena como la base `.sadb` que usa: CVEs nuevos, hashes de malware recientes (MalwareBazaar `recent.csv`), reglas YARA y el baseline de confianza (spec 013) **envejecen**. Hoy, actualizar significa **re-empaquetar y re-desplegar todo** a los 200 servidores. El operador quiere **mantener la base al día** en los equipos que ya tienen el build, **sin re-desplegar el binario**, operándolo desde `make menu`.

La solución respeta la constitución: el **análisis** en los servidores sigue 100% offline, de solo lectura y sin IA (Principio I/II). El **enriquecimiento** (con internet, IA opcional) ocurre en la estación de **build**, produciendo una base `.sadb` **firmada y versionada**. La **actualización** es una operación **separada del análisis**: distribuir e instalar esa base firmada, **verificando la firma antes de activarla** (reutiliza la importación atómica existente, `vulndb.Import`/`VerifySignature`, spec 002). El análisis nunca abre conexiones de red; solo lee la base ya instalada.

Explícitamente **fuera de alcance**: escaneo activo de red estilo Nuclei/Ffuf/Amass (viola el Principio I). Los comandos de corrección siguen siendo solo de plantillas versionadas (Principio IV).

## Clarifications

### Session 2026-11-26

- Q: ¿Cómo llega la base nueva firmada a los servidores desplegados? → A: **Por el ZIP que genera `make package`** (que ya incluye `base/latest.sadb` firmada). NO hay push/scp ni espejo interno de pull: se usa el mismo canal de distribución del zip que ya existe. El servidor, al desplegar el zip, verifica la firma y activa la base atómicamente (`vulndb.Import`).
- Q: ¿Con qué cadencia se mantiene al día? → A: **Regularmente** (refresco programado de la base en el build), de modo que cada zip que se genera lleva una base fresca y firmada. El operador no tiene que acordarse de refrescar a mano.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Refrescar la base en el build (Priority: P1)

Desde `make menu`, el operador refresca la base en la estación de build: reconstruye `.sadb` con los datos más recientes (CVEs, hashes, YARA, baseline) y la firma. Obtiene una base nueva, versionada y firmada, lista para distribuir.

**Why this priority**: sin una base fresca y firmada no hay nada que distribuir; es el origen de todo el flujo.

**Independent Test**: ejecutar la opción de menú "refrescar base"; verificar que produce una `.sadb` con versión/fecha nuevas y firma válida.

**Acceptance Scenarios**:

1. **Given** la estación de build con internet, **When** el operador elige "refrescar base", **Then** se genera una `.sadb` nueva, versionada, firmada y verificable con la llave pública.
2. **Given** que no hay cambios de fuentes recientes, **When** se refresca, **Then** la operación informa que la base ya estaba al día (sin trabajo innecesario).

### User Story 2 - Actualizar la base de un equipo, de forma segura (Priority: P1)

El operador actualiza la base de un servidor desplegado con una `.sadb` más nueva: el equipo **verifica la firma**, la instala de forma **atómica** y, si la firma o la instalación fallan, **hace rollback** a la base anterior. El binario NO se re-despliega.

**Why this priority**: es el corazón de "mantener al día sin re-desplegar"; sin seguridad (firma + atómico + rollback) sería peligroso.

**Independent Test**: instalar una `.sadb` nueva firmada en un equipo de prueba; verificar activación atómica y que una base con firma inválida se rechaza dejando la anterior intacta.

**Acceptance Scenarios**:

1. **Given** una `.sadb` más nueva con firma válida, **When** el operador la instala, **Then** queda activa de forma atómica y el análisis siguiente usa la base nueva, sin tocar el binario.
2. **Given** una `.sadb` con **firma inválida** o corrupta, **When** se intenta instalar, **Then** se **rechaza** y la base anterior sigue activa (rollback; cero downtime de detección).
3. **Given** una `.sadb` **más vieja** que la activa, **When** se intenta instalar, **Then** se advierte y no se degrada la base (salvo que el operador fuerce explícitamente).

### User Story 3 - Ver qué tan vieja está la base de cada equipo (Priority: P1)

El operador ve, para su flota, la **antigüedad** de la base de cada equipo (versión/fecha de la `.sadb` activa) y cuáles están desactualizados respecto a la última base del build.

**Why this priority**: sin visibilidad, el operador no sabe a quién actualizar; convierte "tiempo real" en algo accionable.

**Independent Test**: con reportes/estado de varios equipos, listar la versión de base de cada uno y marcar los desactualizados contra un umbral.

**Acceptance Scenarios**:

1. **Given** el estado de varios equipos, **When** el operador abre la vista de flota, **Then** ve por equipo la versión/fecha de su base y si está desactualizada.
2. **Given** un umbral de antigüedad (p. ej. > 7 días), **When** se consulta, **Then** los equipos por encima del umbral se marcan claramente.

### User Story 4 - La base fresca viaja en el zip (Priority: P2)

El refresco regular de la base deja el `dist/server-analytic-<versión>.zip` con una base fresca y firmada. El operador distribuye ese zip por su canal existente (el mismo con el que desplegó); al abrirlo en cada servidor, se verifica la firma y se activa la base nueva atómicamente. No hay un canal de distribución nuevo.

**Why this priority**: escala a 200 servidores reutilizando el flujo del zip que ya existe; depende de US1/US2.

**Independent Test**: refrescar la base, regenerar el zip, desplegarlo en un equipo de prueba y verificar que la base activa es la nueva (firma verificada, activación atómica).

**Acceptance Scenarios**:

1. **Given** un refresco de base, **When** se regenera el zip, **Then** el zip contiene la base fresca firmada y su versión visible.
2. **Given** ese zip desplegado en un servidor, **When** se abre/instala, **Then** el servidor verifica la firma y activa la base nueva atómicamente, sin canal de distribución adicional.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: Desde `make menu`, el operador DEBE poder **refrescar la base** en la estación de build: reconstruir `.sadb` con los datos más recientes y firmarla, produciendo una base versionada. El refresco DEBE poder correr **regularmente/programado** (no solo manual), de modo que cada zip generado lleve una base fresca.
- **FR-012**: La distribución de la base DEBE ser **por el mismo zip de `make package`** (que ya incluye `base/latest.sadb` firmada); NO se introduce un canal nuevo (ni push/scp ni espejo de pull). El servidor activa la base al desplegar el zip, verificando la firma.
- **FR-002**: El sistema DEBE poder **instalar una `.sadb` más nueva** en un equipo desplegado **sin re-desplegar el binario**, reutilizando la importación atómica con verificación de firma existente (`vulndb.Import`/`VerifySignature`).
- **FR-003**: La instalación DEBE **verificar la firma** de la base contra la llave pública confiable **antes de activarla**; una firma inválida o corrupta DEBE **rechazarse** dejando la base anterior activa (rollback, sin degradar la detección).
- **FR-004**: La activación DEBE ser **atómica**: en ningún momento el análisis usa una base a medio escribir; si falla, la base anterior permanece.
- **FR-005**: Instalar una base **más vieja** que la activa DEBE advertirse y no degradar por defecto; solo con una acción explícita del operador.
- **FR-006**: El sistema DEBE exponer la **antigüedad/versión de la base activa** de cada equipo y marcar los **desactualizados** contra un umbral configurable.
- **FR-007**: El **análisis** NO DEBE abrir conexiones de red en ningún caso (Principio I). La actualización es una operación **separada**, iniciada por el operador, nunca disparada por el análisis.
- **FR-008**: Toda base distribuida DEBE ser **firmada y versionada**; el equipo NUNCA activa una base sin firma válida.
- **FR-009**: La feature NO DEBE introducir escaneo activo de red (Nuclei/Ffuf/Amass): la detección sigue siendo pasiva y offline.
- **FR-010**: Los comandos de corrección siguen proviniendo **solo de plantillas versionadas embebidas** (Principio IV); actualizar la base NO cambia el origen de los comandos.
- **FR-011**: Cada actualización DEBE quedar **registrada de forma auditable** (qué base, qué versión, resultado) en el directorio propio de la herramienta.

### Key Entities

- **Base `.sadb` firmada**: paquete de datos de detección (CVEs, hashes, YARA, baseline) con versión, fecha de generación y firma; ya existe.
- **Estado de base por equipo**: versión/fecha de la base activa de un equipo y si está desactualizada respecto a la última del build.
- **Registro de actualización**: entrada auditable de una instalación (versión origen/destino, resultado, rollback si lo hubo).

## Success Criteria *(mandatory)*

- **SC-001**: El operador puede actualizar la detección de un servidor desplegado a una base más nueva **sin re-desplegar el binario** y con **cero** conexiones de red durante el análisis.
- **SC-002**: Una base con firma inválida o corrupta se **rechaza el 100%** de las veces, dejando la base anterior activa (0 casos de activación insegura).
- **SC-003**: La activación es atómica: en ninguna ventana de prueba el análisis usa una base incompleta.
- **SC-004**: El operador ve la antigüedad de la base de cada equipo y puede identificar en segundos los desactualizados contra el umbral.
- **SC-005**: Tras un refresco, la **vista de flota** identifica en segundos qué equipos quedan desactualizados (base más vieja que la última del build); cada equipo que recibe el zip **verifica la firma** antes de activar. (No hay push con resumen por equipo: la distribución es por el zip, FR-012.)
- **SC-006**: El análisis sigue pasando la compuerta de "cero red / sin IA" (sin regresión del Principio I/II).

## Assumptions

- La estación de build tiene internet; los 200 servidores no (o solo red interna controlada). El enriquecimiento con IA ocurre solo en el build (spec 013).
- La importación atómica con verificación de firma ya existe (spec 002); esta feature la **orquesta** y le agrega la vista de flota y el flujo de menú, no reinventa la criptografía.
- "Tiempo real" significa, en el modelo offline, **base lo más fresca posible** + distribución fácil, no streaming continuo.

## Out of Scope

- Escaneo activo de red (Nuclei/Ffuf/Amass): viola el Principio I.
- Ejecutar IA en los servidores: prohibido (Principio I/II).
- Cambiar el origen de los comandos de corrección (siguen de plantillas versionadas, Principio IV).
- Actualizar el **binario** del escáner por este canal (esta feature actualiza solo la **base**; el binario se actualiza re-desplegando el paquete).
