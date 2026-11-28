# Contract: cobertura de detección (011)

Toda detección de esta feature es de **solo lectura, offline y sin IA** (FR-012/FR-013/FR-015). Nunca
abre puertos, nunca se conecta, nunca explota ni prueba logins (Principios I/III).

## US1 — Exposición y superficie de ataque

| Entrada observada (solo lectura) | Salida requerida |
|---|---|
| Servicio escuchando fuera de loopback | Hallazgo con `bind_interface`, `externally_reachable=true`, versión si observable, CVE si existe (FR-001) |
| Firewall local desactivado/permisivo | Se refleja como factor que sube la exposición en la prioridad (FR-002) |
| Servicio solo en loopback | Se reporta con menor prioridad, sin ocultarlo (FR-003) |
| Versión obtenible solo sondeando por red | NO se sondea; la versión queda vacía (Principio I) |

## US2 — Credenciales/accesos débiles (por inspección)

| Entrada observada | Salida requerida |
|---|---|
| Cuenta sin contraseña / login mal deshabilitado | Hallazgo con remediación (FR-004) |
| Hash de cuenta por defecto conocido (lista embebida) | Hallazgo (sin crackear nada) |
| SSH `PermitRootLogin yes` / `PasswordAuthentication yes` | Hallazgo de config insegura |
| Secreto/credencial en archivo con permisos abiertos | Hallazgo con el secreto **enmascarado** (FR-006) |
| Cualquier credencial | NUNCA se prueba login, fuerza bruta ni conexión al servicio (FR-005) |
| Hash salado no-default | NO se intenta crackear (sería ataque, Principio III) |

## US3 — Caminos de ataque (por reglas deterministas)

| Entrada | Salida requerida |
|---|---|
| Hallazgos que cumplen TODAS las condiciones de una regla de camino | Un `attack_path` con título, severidad, `why` y los fingerprints (FR-007) |
| Falta alguna condición de la regla | NO se emite el camino (cero especulación, FR-008) |
| Hay caminos emitidos | El plan de acción prioriza primero el riesgo encadenado (FR-009) |
| Mismas entradas, otra corrida | Mismos caminos (determinista, sin IA — FR-015) |

## US4 — Nuevas clases (inspección offline)

| Clase | Entrada observada | Salida |
|---|---|---|
| TLS/certificados | Certificado vencido o cifrado/protocolo débil en archivos | Hallazgo con remediación (FR-010) |
| Servidor web | Directiva insegura conocida en su config | Hallazgo, sin conectarse (FR-010) |
| App/CMS | Versión vulnerable detectable por archivos | Hallazgo con CVE si está en la base offline |
| Contenedor | Mala configuración en Dockerfile/compose/config | Hallazgo con remediación |
| Todas | — | Estructura y guía estándar: ID, severidad, evidencia, pasos, verificación, referencias (FR-011) |

## Garantías transversales

- `tests/nonet` y las pruebas de solo lectura permanecen verdes (FR-012).
- El análisis completo corre en un entorno **sin IA** sin perder ningún detector (FR-015).
- Sigue siendo un binario único; las listas/reglas van embebidas (FR-013).
- No se copia código de ARTEX (FR-014).
- Degradación: sin privilegios o sin base de vulnerabilidades, lo no evaluable se reporta como tal, no
  como "sin hallazgos".
