# Feature Specification: Fuentes de reglas configurables y refresco simple

**Feature Branch**: `015-rule-feeds`

**Created**: 2026-11-27

**Status**: Draft

**Input**: User description: "¿Podemos investigar tener un 'api de reglas' para estar también actualizados siempre? La manera de actualizar debería ser sencilla (desde `make menu`), no un flujo de spec."

## Resumen del problema

La calidad de la detección depende de sus **reglas y fuentes**: reglas YARA (YARA-Forge), avisos de CVE (OSV, MSRC, ELSA, Arch), hashes de malware (MalwareBazaar), EPSS, y el baseline de confianza (spec 013). Hoy esas fuentes están **codificadas** en el build (`dbbuilder/sources`, interfaz `Source`). El operador quiere: (1) un **"api de reglas"** — un conjunto de fuentes de reglas que se pueda ver, habilitar/deshabilitar y mantener al día; (2) **actualizarlas de forma sencilla desde `make menu`**, con un solo paso, sin tocar código ni un flujo de spec-kit.

Respeta la constitución: toda la obtención/curación de reglas ocurre en el **build** (con internet); el escáner en los 200 servidores sigue 100% offline, de solo lectura y sin IA, consumiendo las reglas ya horneadas en la base `.sadb`. La distribución a los servidores es **por el zip** (spec 014); mantener las reglas al día reutiliza ese mismo flujo. No hay escaneo activo de red.

Esta feature **formaliza y abre** lo que ya existe en germen (la interfaz `Source` y sus fuentes) y lo hace **operable y extensible** sin re-codificar.

## Clarifications

### Session 2026-11-27

- Q: ¿Qué alcance tiene el "api de reglas"? → A: **Configurable**: un botón simple en `make menu` para **refrescar todas las reglas** (US1) + **listar y habilitar/deshabilitar fuentes por configuración** (US2), reutilizando las fuentes existentes. **Agregar fuentes nuevas por configuración (US3) queda diferido** a una iteración futura (Out of Scope por ahora), para no cargar con el riesgo de validar/parsear feeds declarados arbitrarios.

- Q: ¿Configuración de fuentes por archivo dedicado o por `DB_SOURCES`? → A: **Por `DB_SOURCES`/`--sources`** (decisión 2026-11-27), listado con `make db-sources`; sin archivo aparte.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Refrescar las reglas con un paso simple (Priority: P1)

Desde `make menu`, el operador refresca **todas las fuentes de reglas** (reglas YARA, avisos, hashes, baseline) en un solo paso; obtiene una base nueva, firmada y versionada, lista para distribuir por el zip.

**Why this priority**: es el pedido central ("actualizar sencillo desde el menú"); sin esto no hay forma simple de estar al día.

**Independent Test**: ejecutar la opción de menú "actualizar reglas"; verificar que se reconstruye la base con las fuentes al día, firmada, y que informa qué fuentes se actualizaron (o cuáles fallaron, sin abortar todo).

**Acceptance Scenarios**:

1. **Given** la estación de build con internet, **When** el operador elige "actualizar reglas", **Then** se refrescan las fuentes y se genera una base nueva firmada y versionada, en un solo paso.
2. **Given** una fuente temporalmente caída, **When** se refresca, **Then** las demás fuentes se actualizan igual y el resultado indica cuál falló (sin abortar todo).

### User Story 2 - Ver y elegir qué fuentes de reglas se usan (Priority: P2)

El operador puede **listar las fuentes de reglas** disponibles (nombre, qué aportan, última actualización) y **habilitar/deshabilitar** las que quiera, sin editar código, para controlar qué reglas entran a la base.

**Why this priority**: convierte el conjunto de fuentes en un "api de reglas" manejable; útil cuando una fuente no aplica a su entorno o requiere credenciales.

**Independent Test**: listar las fuentes; deshabilitar una; refrescar; verificar que la base no incluye lo de esa fuente y que el reporte de build lo indica.

**Acceptance Scenarios**:

1. **Given** el conjunto de fuentes, **When** el operador las lista, **Then** ve cada una con su nombre, aporte y última actualización.
2. **Given** una fuente deshabilitada en la configuración, **When** se refresca, **Then** esa fuente se omite y la base lo refleja.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: Desde `make menu`, el operador DEBE poder **refrescar todas las fuentes de reglas en un solo paso**, produciendo una base `.sadb` nueva, firmada y versionada (sin tocar código ni un flujo de spec-kit).
- **FR-002**: El refresco DEBE ser **resiliente**: si una fuente falla (caída, sin credencial), las demás se actualizan igual y el resultado DEBE indicar qué fuente falló y por qué, sin abortar todo.
- **FR-003**: El operador DEBE poder **listar las fuentes de reglas** con su nombre, qué aportan y su última actualización.
- **FR-004**: El operador DEBE poder **habilitar/deshabilitar** fuentes por **configuración** (no por código); la base resultante DEBE reflejar solo las habilitadas.
- **FR-006**: Toda la obtención de reglas DEBE ocurrir en el **build** (con internet). El escáner en los servidores NO DEBE obtener reglas por red ni usar IA (Principios I/II); consume solo las reglas horneadas en la base.
- **FR-007**: La base con las reglas actualizadas DEBE ser **firmada y versionada**; se distribuye por el **zip** (spec 014) y se activa en el servidor verificando la firma (atómico), sin canal nuevo.
- **FR-008**: Cada regla incorporada DEBE conservar su **origen/fuente** en la base (auditable), coherente con la evidencia de spec 012/013.
- **FR-009**: La configuración de fuentes DEBE tener **valores por defecto seguros** (el conjunto actual de fuentes), de modo que sin configurar nada el comportamiento sea el de hoy.
- **FR-010**: NO DEBE introducirse escaneo activo de red ni cambiar el origen de los comandos de corrección (siguen de plantillas versionadas, Principio IV).

### Key Entities

- **Fuente de reglas**: una fuente del build (ya existe la interfaz `Source`): nombre, tipo (reglas YARA, avisos CVE, hashes de malware, etc.), origen/URL, credencial opcional, habilitada/deshabilitada, última actualización.
- **Configuración de fuentes**: declaración (archivo) de qué fuentes se usan y cuáles están habilitadas, con valores por defecto seguros (el conjunto actual).
- **Base `.sadb` firmada** (ya existe): el producto horneado que consume el escáner offline; cada regla lleva su origen.

## Success Criteria *(mandatory)*

- **SC-001**: El operador actualiza todas las reglas con **un solo paso** desde el menú y obtiene una base firmada nueva, sin editar código.
- **SC-002**: Si una fuente falla, el refresco completa con las demás e **informa con precisión** cuál falló (0 casos de "todo abortado por una fuente").
- **SC-003**: El operador puede listar las fuentes y **habilitar/deshabilitar** una por configuración; la base refleja el cambio.
- **SC-004**: El análisis en los servidores sigue **100% offline y sin IA** (sin regresión del Principio I/II).
- **SC-005**: Sin configuración, el comportamiento es idéntico al actual (valores por defecto seguros).

## Assumptions

- "Api de reglas" significa, en el modelo offline, **fuentes de reglas configurables cuyo contenido se hornea en el build**; no un endpoint que los servidores consulten en vivo (eso violaría el Principio I).
- Reutiliza la interfaz `Source` y las fuentes existentes de `dbbuilder/sources`, más el flujo de firma/distribución por zip (spec 014).
- "Tipo soportado" acota qué fuentes nuevas puede agregar el operador por configuración (formatos que el build ya sabe parsear); fuentes de formatos nuevos requieren código (fuera de alcance de la configuración).

## Out of Scope

- **Agregar fuentes de reglas NUEVAS por configuración** (US3, extensible): diferido a una iteración futura (decisión de la sesión 2026-11-27). Esta iteración cubre refrescar + listar + habilitar/deshabilitar las fuentes existentes.
- Que los servidores consulten un "api de reglas" en vivo por red (viola Principio I).
- Ejecutar IA en los servidores (Principios I/II).
- Un parser nuevo para un formato de reglas no soportado (eso es código, no configuración).
- Cambiar el origen de los comandos de corrección (Principio IV).
