# Feature Specification: Análisis y detección de vulnerabilidades más profundos

**Feature Branch**: `011-deepen-vuln-analysis`

**Created**: 2026-11-26

**Status**: Draft

**Input**: User description: "Me gustaría sacar funcionalidades de ARTEX, lo que nos haría falta traer de allá, por ejemplo temas de análisis y vulnerabilidades. Me gustaría refinar y tener esta herramienta lo mejor hecha posible."

## Contexto y límites (leer primero)

ARTEX es una plataforma de pentest autónoma guiada por IA que **explota** vulnerabilidades, **abre
puertos/servicios** y razona con un modelo. Dos límites duros enmarcan esta feature:

1. **Licencia (AGPL-3.0).** No se copia código de ARTEX. Las ideas y clases de hallazgos no son
   propiedad de nadie, pero la implementación se escribe de forma independiente para esta herramienta.
2. **Constitución (NO NEGOCIABLE).** El núcleo de ARTEX (explotación activa, puertos de escucha, IA que
   actúa) choca de frente con los Principios I (sin red, sin puertos en el análisis) y III (solo lectura,
   sin explotar ni ejecutar payloads). Por eso esta feature **no trae** el motor de ARTEX: trae el
   **valor de análisis** —qué clases de problemas detecta un buen pentest— reimplementado como
   **detección de solo lectura, offline**, con la cobertura y el contexto que hoy nos faltan.

En una frase: **detectar más y mejor lo que un pentester encontraría, sin atacar nada.**

## Clarifications

### Session 2026-11-26

- Q: ¿El análisis (y todos los detectores nuevos) debe funcionar sin ninguna IA, dado que los
  servidores donde se despliega no tienen vLLM ni IA local? → A: Sí. El análisis completo, incluidas
  todas las clases y la correlación nuevas, funciona **sin ninguna IA y sin ninguna dependencia de IA**:
  es 100 % por reglas deterministas y offline. La herramienta corre completa en servidores que no
  tienen vLLM ni IA local. La IA asesora de la consola (spec 008) sigue apagada por defecto y nunca es
  requisito para analizar.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Mi superficie de ataque real, con contexto (Priority: P1)

El operador quiere ver, de un vistazo, qué está realmente expuesto y por qué importa: servicios
escuchando fuera de loopback, su versión y si esa versión tiene vulnerabilidades conocidas, el estado
del firewall, y qué de eso es alcanzable desde la red. Hoy ve puertos y servicios; quiere el **contexto
de exposición** que hace que un hallazgo pase de "dato" a "riesgo priorizado".

**Why this priority**: La exposición es lo que un atacante ve primero. Darle contexto (expuesto a
0.0.0.0 + versión vulnerable + sin firewall) es el mayor salto de valor y es 100 % de solo lectura.

**Independent Test**: En un equipo con un servicio vulnerable escuchando en todas las interfaces,
confirmar que el reporte lo marca como expuesto, con su versión, su CVE si lo hay, el estado del
firewall y una prioridad acorde — sin que la herramienta se conecte a ese servicio para "probarlo".

**Acceptance Scenarios**:

1. **Given** un servicio escuchando en 0.0.0.0 con una versión con CVE conocido, **When** corre el
   análisis, **Then** el hallazgo indica exposición de red, la versión, el CVE y una prioridad alta.
2. **Given** el firewall local desactivado o permisivo, **When** corre el análisis, **Then** el reporte
   lo refleja como factor que aumenta la exposición de los servicios.
3. **Given** un servicio solo en loopback, **When** corre el análisis, **Then** se reporta con menor
   prioridad por no estar expuesto, sin dejar de listarlo.

---

### User Story 2 - Credenciales y accesos débiles, sin hacer de pentester (Priority: P1)

El operador quiere que la herramienta detecte credenciales por defecto, débiles, vacías o expuestas, y
configuraciones de acceso inseguras — **leyendo** la configuración y el estado del sistema, nunca
probando logins ni fuerza bruta. Por ejemplo: cuentas sin contraseña, SSH que permite root o password,
claves y secretos en texto plano, archivos de credenciales con permisos abiertos, servicios con
configuración de autenticación por defecto.

**Why this priority**: El acceso por credenciales débiles es la vía de entrada más común. Detectarlo por
inspección (no por ataque) es exactamente lo que cabe en la constitución y rinde muchísimo.

**Independent Test**: Sembrar una cuenta sin contraseña, SSH con PermitRootLogin yes y un secreto en
texto plano, y confirmar que los tres se detectan, con su guía de corrección — sin que la herramienta
intente autenticarse en ningún servicio.

**Acceptance Scenarios**:

1. **Given** una cuenta sin contraseña o con contraseña en lista débil conocida (por su hash, offline),
   **When** corre el análisis, **Then** se reporta como hallazgo con remediación.
2. **Given** configuración de servicio con autenticación por defecto o insegura (según reglas
   embebidas), **When** corre el análisis, **Then** se reporta sin intentar acceder al servicio.
3. **Given** un secreto en texto plano en una ruta legible, **When** corre el análisis, **Then** se
   reporta enmascarado (ruta + tipo + fragmento), nunca el secreto completo.

---

### User Story 3 - Qué hallazgos se encadenan en un riesgo real (Priority: P2)

El operador tiene muchos hallazgos y quiere entender cuáles, combinados, forman un camino de ataque
real, para arreglar primero lo que de verdad importa. Quiere una **correlación por reglas** (no una IA
que actúe) que señale, por ejemplo: "servicio expuesto + versión vulnerable + sin firewall = camino de
entrada" o "secreto expuesto + cuenta con ese secreto = escalamiento".

**Why this priority**: Priorizar por explotabilidad real (no solo por severidad individual) es el salto
cualitativo de un pentest. Hecho con reglas sobre los datos del análisis, es determinista y auditable.

**Independent Test**: Con un conjunto de hallazgos que forman un camino conocido, confirmar que el
reporte los agrupa como un "camino de ataque" priorizado, explicando por qué, sin ejecutar nada.

**Acceptance Scenarios**:

1. **Given** hallazgos que combinados forman un camino de ataque reconocido por las reglas, **When**
   corre el análisis, **Then** el reporte los presenta como un camino priorizado con su explicación.
2. **Given** hallazgos aislados sin combinación peligrosa, **When** corre el análisis, **Then** no se
   inventan caminos: cada uno se prioriza por sí mismo.

---

### User Story 4 - Más cobertura de clases de vulnerabilidad (Priority: P2)

El operador quiere que la herramienta cubra más clases de problemas que hoy se le escapan y que un
pentest sí vería: configuración insegura de servidores web, TLS/certificados débiles o vencidos,
aplicaciones web o CMS desactualizados detectables por sus archivos/versión, y malas configuraciones de
contenedores — todo por **inspección de archivos, versiones y configuración**, offline.

**Why this priority**: Amplía la cobertura (Principio V) hacia donde están los riesgos reales modernos,
sin cambiar el modelo de solo lectura.

**Independent Test**: Sembrar un certificado TLS vencido, una configuración de servidor web insegura y
un CMS desactualizado, y confirmar que los tres se detectan con su guía, offline.

**Acceptance Scenarios**:

1. **Given** un certificado TLS vencido o con cifrado débil en un archivo del equipo, **When** corre el
   análisis, **Then** se reporta con remediación.
2. **Given** una configuración de servidor web con una directiva insegura conocida, **When** corre el
   análisis, **Then** se reporta sin conectarse al servidor.
3. **Given** una aplicación web/CMS con versión vulnerable detectable por sus archivos, **When** corre
   el análisis, **Then** se reporta con el CVE si existe en la base offline.

### Edge Cases

- **Nada que inspeccionar**: si un servicio no deja configuración legible, se reporta como "no evaluado"
  con su motivo, nunca se intenta sondearlo por la red (Principio I).
- **Sin base de vulnerabilidades**: la detección por versión/CVE se degrada con aviso; la detección por
  configuración (exposición, credenciales, TLS) sigue funcionando offline.
- **Sin privilegios**: lo que no se puede leer por permisos se reporta como cobertura perdida, no como
  "sin hallazgos".
- **Falsos positivos de correlación**: un camino de ataque solo se afirma si todas sus condiciones están
  presentes en el análisis; nunca por inferencia especulativa.
- **Secretos**: siempre enmascarados en el reporte (ruta, tipo, fragmento), nunca el valor completo.

## Requirements *(mandatory)*

### Functional Requirements

#### Exposición y superficie de ataque (US1)

- **FR-001**: El análisis DEBE enriquecer cada servicio/puerto detectado con contexto de exposición: la
  interfaz de enlace (loopback vs todas), si es alcanzable fuera del equipo, su versión cuando sea
  observable y las vulnerabilidades conocidas de esa versión (offline).
- **FR-002**: El análisis DEBE incorporar el estado del firewall/filtrado local como factor de
  exposición en la priorización de los servicios expuestos.
- **FR-003**: La prioridad de un hallazgo de servicio DEBE subir con la exposición real (expuesto +
  vulnerable + sin filtrado) y bajar cuando está solo en loopback, sin ocultarlo.

#### Credenciales y accesos débiles, por inspección (US2)

- **FR-004**: El análisis DEBE detectar, **solo por lectura**, debilidades de credenciales/acceso con
  este alcance acotado y factible offline:
  - **Contraseñas vacías o cuentas mal deshabilitadas** (campo de contraseña vacío o un placeholder que
    no bloquea el login).
  - **Hashes de credenciales por defecto conocidos**: solo cuando el hash es comparable contra una lista
    embebida — es decir, hashes **sin sal** o hashes **publicados** de defaults de servicios/appliances
    comunes. La comparación es por igualdad exacta contra la lista, nunca un cálculo de adivinanza.
  - **Configuración de autenticación insegura** (p. ej. SSH que permite root/password, política de
    contraseñas débil), por lectura de la config.
  - **Archivos de credenciales/secretos con permisos abiertos**, siempre enmascarados.
  Los hashes **salados no-default** (p. ej. sha512crypt con sal propia) NO se comparan contra ninguna
  lista ni se intentan adivinar: para esas cuentas solo se evalúa la **política** (antigüedad, permisos,
  reglas), nunca la fortaleza de la contraseña en sí.
- **FR-005**: La herramienta NUNCA DEBE intentar autenticarse, probar logins, hacer fuerza bruta ni
  conectarse a un servicio para validar una credencial (Principio I y III).
- **FR-006**: Los secretos detectados DEBEN reportarse enmascarados (ruta, tipo, fragmento), nunca el
  valor completo (Principio VII).

#### Correlación y caminos de ataque, por reglas (US3)

- **FR-007**: La herramienta DEBE correlacionar hallazgos por **reglas deterministas** sobre los datos
  del análisis para señalar caminos de ataque (combinaciones peligrosas), con una explicación de por qué.
- **FR-008**: Un camino de ataque solo DEBE afirmarse cuando TODAS sus condiciones están presentes en el
  análisis; no se infieren caminos especulativos ni se usa una IA para decidirlos en el núcleo.
- **FR-009**: Los caminos de ataque DEBEN influir en el plan de acción priorizado, poniendo primero lo
  que forma un riesgo encadenado real.

#### Más cobertura de clases de vulnerabilidad (US4)

- **FR-010**: El análisis DEBE ampliar la cobertura, por inspección offline de archivos, versiones y
  configuración, a: TLS/certificados (vencidos, cifrado débil), configuración insegura de servidores web,
  aplicaciones web/CMS desactualizados detectables por sus archivos, y malas configuraciones de
  contenedores.
- **FR-011**: Cada nueva clase DEBE producir hallazgos con la misma estructura y guía de remediación que
  el resto (identificador, severidad, evidencia, pasos, verificación, referencias — Constitución IV).

#### Límites transversales (toda la feature)

- **FR-012**: Todas las detecciones nuevas DEBEN ser de **solo lectura y offline**: sin abrir puertos,
  sin conexiones salientes en el análisis, sin explotar ni ejecutar payloads (Principios I y III). La
  puerta `tests/nonet` y las pruebas de solo lectura DEBEN seguir verdes.
- **FR-013**: La herramienta sigue siendo un **binario único** sin dependencias de runtime. Todo el
  razonamiento nuevo (exposición, credenciales, caminos de ataque, nuevas clases) es por **reglas
  deterministas, de solo lectura y offline** dentro del análisis: **no hay IA en el núcleo** del scan.
  La IA asesora opt-in de la consola (spec 008) sigue existiendo por separado, pero no forma parte de
  esta feature ni participa del análisis. No se incorpora el motor, los servicios ni la IA autónoma de
  ARTEX (Principio II).
- **FR-014**: No se copia código de ARTEX (AGPL-3.0): las nuevas detecciones y reglas se escriben de
  forma independiente para esta herramienta.
- **FR-015**: El análisis completo —incluidas todas las detecciones y la correlación de esta feature—
  DEBE ejecutarse **sin ninguna IA y sin ninguna dependencia de IA**, en servidores que no tienen vLLM
  ni ninguna IA local. La IA NUNCA DEBE ser un requisito para analizar; su ausencia no degrada ni
  bloquea ningún detector ni la correlación por reglas.

### Key Entities *(include if data involved)*

- **Contexto de exposición**: por servicio/puerto, la interfaz de enlace, alcanzabilidad externa,
  versión observada, CVE asociados y el efecto del firewall; alimenta la prioridad.
- **Hallazgo de acceso débil**: cuenta/credencial/secreto/config insegura detectada por lectura, con su
  evidencia enmascarada cuando aplica.
- **Camino de ataque**: una combinación nombrada de hallazgos que forma un riesgo encadenado, con sus
  condiciones (todas presentes) y su explicación; influye en el plan.
- **Clase de vulnerabilidad nueva**: TLS/cert, web server, app/CMS, contenedor — cada una un detector de
  solo lectura más dentro del análisis existente.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: El 100 % de los servicios expuestos fuera de loopback se reportan con su contexto
  (interfaz, versión si observable, CVE si existe, efecto del firewall).
- **SC-002**: En un equipo sembrado con 3 debilidades de credenciales/acceso (cuenta sin contraseña, SSH
  inseguro, secreto expuesto), las 3 se detectan por inspección, sin un solo intento de autenticación.
- **SC-003**: Cuando existe un camino de ataque sembrado, se reporta como camino priorizado con su
  explicación en el 100 % de los casos; no se reporta ningún camino cuyas condiciones no estén todas
  presentes (cero caminos especulativos).
- **SC-004**: La cobertura de clases de vulnerabilidad aumenta de forma verificable: cada nueva clase
  (TLS/cert, web server, app/CMS, contenedor) detecta su caso sembrado con guía de remediación.
- **SC-005**: El análisis completo sigue sin red y de solo lectura en el 100 % de las corridas (puertas
  `tests/nonet` y de solo lectura verdes), sigue siendo un binario único, y se ejecuta de principio a
  fin en un servidor **sin vLLM ni ninguna IA local** sin perder ningún detector (cero dependencia de
  IA, verificable corriendo el análisis en un entorno sin IA).
- **SC-006**: Ningún secreto aparece completo en ningún reporte (100 % enmascarado).

## Assumptions

- **Solo lectura, offline, por defecto.** Esta feature amplía detección por inspección; no introduce
  explotación, sondeo de red ni IA que actúe en el análisis. Cualquier capacidad activa exigiría una
  enmienda explícita de los Principios I/III (gobernanza aparte) y no se asume aquí.
- **La IA, si se usa, es la de la consola** (spec 008): opt-in, local por defecto, asesora, con secretos
  enmascarados, y nunca ejecuta ni cambia veredictos. El núcleo del análisis permanece sin IA.
- **No se copia ARTEX** (AGPL-3.0): se toman ideas/clases de hallazgos, reimplementadas de forma
  independiente.
- **Se apoya en bases y formatos consolidados** del ecosistema de seguridad cuando sea viable
  (Constitución V), offline.
- **Detección de credenciales débiles = comparación offline** (hashes contra listas conocidas,
  configuración contra reglas), nunca prueba en vivo.
- **La correlación es por reglas versionadas** en el binario, determinista y auditable.

## Dependencies

- Detectores actuales de puertos/servicios, cuentas, hardening, sistema de archivos y malware
  (Constitución V; spec 001).
- Base de vulnerabilidades offline y su mapeo por versión (specs 001 y 006).
- Plan de acción priorizado y plantillas de remediación (Constitución IV; specs 003 y 007).
- Marcas del operador y reporte (specs 008 y 010) para presentar y descartar hallazgos.

## Out of Scope

- Explotación activa, sondeo o ataque a servicios (propios o ajenos): prohibido por Principios I y III.
- Abrir puertos, agentes o daemons para el análisis; conexiones salientes en el análisis.
- Incorporar el motor, los servicios web o la IA autónoma de ARTEX, o copiar su código (AGPL-3.0).
- Una IA que decida veredictos o actúe en el núcleo del análisis (la IA sigue siendo asesora y solo en
  la consola, spec 008).
- Pentest autónomo o no supervisado.
