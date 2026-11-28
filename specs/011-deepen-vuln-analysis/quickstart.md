# Quickstart / Validation: Análisis y detección más profundos (011)

Valida la feature de extremo a extremo. Todo es de solo lectura, offline y **sin IA**. Ejecutar en un
equipo de prueba propio (idealmente un contenedor con casos sembrados).

## Prerequisites

- `server-analytic` compilado (`make build`).
- Una base de vulnerabilidades offline importada (para el mapeo versión→CVE de US1/US4).
- Casos sembrados (ver cada escenario).

## Scenario 1 — Exposición con contexto (US1, FR-001..FR-003, SC-001)

1. Levantar un servicio con versión vulnerable escuchando en 0.0.0.0 y el firewall abierto; correr el
   análisis.
2. **Esperado**: el hallazgo marca `externally_reachable`, la versión, el CVE y una prioridad alta por
   la exposición; un servicio equivalente solo en loopback aparece con menor prioridad, sin ocultarse.
   La herramienta no se conectó al servicio para "probarlo".

## Scenario 2 — Credenciales/accesos débiles por inspección (US2, FR-004..FR-006, SC-002/SC-006)

1. Sembrar: una cuenta sin contraseña, SSH con `PermitRootLogin yes`, y un secreto en texto plano con
   permisos abiertos; correr el análisis.
2. **Esperado**: los tres se detectan con remediación; el secreto aparece **enmascarado** (ruta, tipo,
   fragmento), nunca completo; **cero intentos de autenticación** en los registros de red (no hay red).

## Scenario 3 — Caminos de ataque por reglas (US3, FR-007..FR-009, SC-003)

1. Sembrar hallazgos que cumplen una regla de camino (p. ej. servicio expuesto + versión vulnerable +
   firewall abierto); correr el análisis.
2. **Esperado**: aparece un `attack_path` con su título, `why` y los fingerprints; el plan pone ese
   riesgo encadenado primero.
3. Quitar una condición (cerrar el firewall) y re-analizar.
4. **Esperado**: el camino ya no se emite (cero caminos especulativos).

## Scenario 4 — Nuevas clases de vulnerabilidad (US4, FR-010/FR-011, SC-004)

1. Sembrar: un certificado TLS vencido, una config de servidor web con directiva insegura, y un CMS con
   versión vulnerable; correr el análisis.
2. **Esperado**: los tres se detectan con guía de remediación y verificación, offline; sin conectarse a
   ningún servicio.

## Scenario 5 — Corre sin IA (FR-013/FR-015, SC-005)

1. Ejecutar el análisis completo en un entorno **sin vLLM ni ninguna IA local** (ninguna IA configurada
   ni alcanzable).
2. **Esperado**: el análisis termina completo, con TODOS los detectores y la correlación de caminos, sin
   degradarse ni fallar por ausencia de IA. Ningún detector depende de IA.

## Gate checks (must stay green)

- `go test ./internal/detectors/... ./internal/findings/...` — detectores nuevos + correlación.
- `go test -tags integration ./tests/nonet/` — el análisis sigue sin red ni puertos (Principios I/III).
- `make lint` (incl. `outfscheck`) — escrituras solo en dirs propios; análisis de solo lectura.
- `go test ./tests/schema/` — `attack_paths` validado; golden 1.5.0 siguen válidos (bump aditivo 1.6.0).
- Prueba "sin IA": el análisis completo corre en un entorno sin IA (Scenario 5).
- Presupuesto: el análisis completo sigue dentro de ≤ 10 min / ≤ 1 CPU sostenido por defecto con las
  nuevas comprobaciones y la correlación.
