# Research: Análisis y detección de vulnerabilidades más profundos (011)

Sin incógnitas externas: todo es offline, de solo lectura y sin IA. La investigación fija cómo encajar
cada frente en los detectores actuales sin romper los principios, y acota lo que NO se puede hacer.

## R1 — Contexto de exposición y prioridad (US1)

- **Decisión**: Enriquecer los hallazgos del detector `ports` (que ya reporta exposición y lee el
  firewall en `firewall.go`) con: la versión del servicio cuando sea observable por inventario/archivos,
  las vulnerabilidades conocidas de esa versión (mapeo offline contra la base OSV/NVD ya integrada), y el
  estado del firewall como **factor de prioridad**. La prioridad sube con exposición real (fuera de
  loopback + versión vulnerable + sin filtrado) y baja en loopback, sin ocultar el hallazgo.
- **Rationale**: Reusa lo que ya existe (exposición, firewall, base de vulnerabilidades, puntuación de
  prioridad); FR-001/FR-002/FR-003. Es 100 % lectura.
- **Alternativas**: sondear el servicio por la red para fingerprinting — **rechazado**: viola Principio I.
  La versión se toma de inventario/archivos, no de un banner remoto.

## R2 — Credenciales/accesos débiles por inspección (US2), con alcance acotado

- **Decisión**: Detectar por **lectura offline**, con alcance acotado y factible (FR-004): (a) cuentas
  sin contraseña o con login deshabilitado mal configurado (`accounts`); (b) **hashes de default
  conocidos** comparados por **igualdad exacta** contra una **lista embebida** — solo hashes **sin sal**
  o hashes **publicados** de defaults de servicios/appliances comunes; los hashes **salados no-default**
  NO se comparan ni se adivinan (para esas cuentas solo se evalúa política); (c) configuración de
  autenticación insegura (SSH `PermitRootLogin yes`/`PasswordAuthentication yes`, política de
  contraseñas, `hardening`); (d) archivos de credenciales/secretos con permisos abiertos (`filesystem`),
  siempre **enmascarados**.
- **Rationale**: Es la vía de entrada más común y cabe entero en solo lectura (FR-004/FR-006). Reusa tres
  detectores existentes.
- **Lo que NO se hace (Principio III)**: NO se prueban logins, NO fuerza bruta, NO se conecta a servicios
  (FR-005). NO se crackean hashes salados (sha512crypt con sal no se puede comparar contra lista estática;
  intentarlo sería cómputo de ataque). "Débil" = vacío, default conocido o política insegura, no
  "adivinado".
- **Alternativas**: integrar un diccionario de contraseñas y crackear — **rechazado**: es fuerza bruta
  offline, fuera del modelo de solo lectura y del presupuesto de CPU.

## R3 — Correlación de caminos de ataque por reglas (US3)

- **Decisión**: Un paso de **post-análisis determinista** en `internal/findings` (nuevo `paths.go`) que
  aplica **reglas versionadas y embebidas**: cada regla declara condiciones (presencia de ciertos
  hallazgos/atributos) y, si TODAS se cumplen, emite un "camino de ataque" con su explicación. Alimenta
  el plan de acción priorizado. Sin IA, sin inferencia especulativa.
- **Rationale**: FR-007/FR-008/FR-009. Determinista = auditable y reproducible; corre sin IA (FR-015).
- **Ejemplos de reglas**: "servicio expuesto + versión vulnerable + firewall abierto = entrada"; "secreto
  expuesto + cuenta que lo usa = escalamiento".
- **Alternativas**: usar la IA para razonar caminos — **rechazado por el usuario y la constitución**: los
  servidores no tienen IA (FR-015) y la IA no actúa en el núcleo. Las reglas se mantienen acotadas para
  no romper el presupuesto de tiempo (coincidencia lineal sobre los hallazgos).

## R4 — Nuevas clases de vulnerabilidad por inspección offline (US4)

- **Decisión**: Añadir comprobaciones de solo lectura, mapeadas a dominios existentes para no
  fragmentar el esquema:
  - **TLS/certificados** (vencidos, cifrado/protocolo débil) → leyendo archivos de certificado y config
    (`hardening`).
  - **Configuración de servidor web insegura** (directivas conocidas) → leyendo sus archivos de config
    (`hardening`).
  - **Apps web/CMS desactualizados** → por archivos/versión, cruzados con la base offline (`appdeps`,
    como el resto de dependencias).
  - **Malas configuraciones de contenedores** → leyendo Dockerfiles/compose/config (`hardening`).
- **Rationale**: Amplía la cobertura (Principio V) sin abrir dominios nuevos en el esquema; cada clase
  produce hallazgos con la estructura y guía estándar (FR-010/FR-011).
- **Alternativas**: crear dominios nuevos en el enum del esquema — **aplazado**: encaja en `hardening`/
  `appdeps`; evita churn de esquema y mantiene la consolidación de flota simple.

## R5 — Impacto de esquema aditivo (1.5.0 → 1.6.0)

- **Decisión**: Un único bump aditivo: bloque de nivel superior `attack_paths` (US3). El contexto de
  exposición (versión, CVE de servicio, efecto del firewall) va en la **evidencia** del hallazgo y en la
  prioridad, sin campos nuevos obligatorios. Lectores 1.5.0 ignoran lo desconocido.
- **Rationale**: Minimiza el cambio de contrato; consolidación de flota intacta (Principio VI).
- **Alternativas**: campos tipados de exposición en cada hallazgo — **aplazado**: la evidencia basta y
  evita ensanchar el esquema; se puede tipar más adelante si hace falta.

## R6 — Sin IA y sin dependencia de IA (FR-013/FR-015)

- **Decisión**: Todo el razonamiento nuevo es por reglas/listas embebidas y offline. Se añade una prueba
  que ejecuta el análisis completo en un entorno **sin IA configurada ni alcanzable** y verifica que
  ningún detector ni la correlación se degradan o fallan por ausencia de IA.
- **Rationale**: Requisito explícito del usuario (servidores sin vLLM) y de la constitución (sin IA en el
  análisis).
- **Alternativas**: ninguna — es un no-negociable.

## R7 — Licencia (FR-014)

- **Decisión**: No se copia código de ARTEX (AGPL-3.0). Se toman ideas/clases de hallazgos (no
  protegibles) y se reimplementan de forma independiente, con nuestras propias reglas, IDs y pruebas.
- **Rationale**: Evitar contaminación AGPL del binario propio y respetar la licencia.
- **Alternativas**: vendorizar/adaptar código de ARTEX — **rechazado**: impondría AGPL y choca con el
  modelo de distribución (Principio VII, dependencias mínimas y firmadas).
