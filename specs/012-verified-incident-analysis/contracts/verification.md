# Contract: verificación de incidentes (012)

Toda verificación es **offline, de solo lectura y sin IA**, con datos ya presentes en la `.sadb`. Nunca
se conecta a la red ni se ejecuta/sandboxea un archivo (Principios I/III).

## Malware: confirmado vs. sospechoso (US1)

| Señales observadas | Confianza |
|---|---|
| Hash en lista de malware conocido, o coincidencia de firma | `confirmed` (FR-001) |
| ≥2 señales fuertes sobre el mismo objeto (hash + YARA) | `confirmed`; la evidencia lista todas (FR-002) |
| Una señal fuerte + indicios débiles | `probable` |
| Solo heurística (sin hash/firma) | `suspected` — nunca `confirmed` (FR-004) |
| — | Los `suspected` no se cuentan como amenazas confirmadas en los resúmenes (FR-003) |

## Vulnerabilidad: ¿aplica de verdad? (US2)

| Entrada | Salida |
|---|---|
| Versión instalada dentro del rango afectado, mismo componente/ecosistema | Se reporta (FR-005/FR-006) |
| Versión ya corregida o fuera del rango | NO se reporta (FR-007) |
| Coincidencia de nombre en otro ecosistema | NO se afirma (FR-006) |
| Versión no comparable (formato no parseable) | Se reporta como `unverifiable`, nunca confirmado ni descartado en silencio (FR-008) |

## Fix real y utilizable (US3)

| Estado del aviso | `fix_availability` | Presentación |
|---|---|---|
| Versión corregida publicada y utilizable para la distro detectada | `available` | Recomienda esa versión real (FR-009) |
| El aviso afirma que no hay corrección | `no_fix` | "Sin corrección publicada todavía" + mitigación/vigilancia; **sin** comando de upgrade falso (FR-010) |
| El aviso no trae el dato de corrección (hueco de datos) | `no_fix_data` | "No se pudo determinar si hay fix"; baja la confianza + vigilancia; nunca afirma "no hay fix" (FR-010) |
| Corregida solo en pre-release/desarrollo | `dev_only` | Se marca como no-estable; no se presenta como fix utilizable (FR-011) |
| Corregida solo en otra plataforma | `not_applicable` | Se indica la limitación (FR-010) |

## Confianza + evidencia (US4)

| Requisito | Comportamiento |
|---|---|
| Todo incidente expone confianza + evidencia | `confidence` + `evidence_signals` (señal, fuente, fuerza) (FR-012) |
| Vocabulario consistente malware ↔ vulnerabilidad | Mismo conjunto `confirmed/probable/suspected/unverifiable` (FR-013) |
| Baja confianza | Deja claro por qué y qué faltaría para confirmarlo (FR-014) |

## Garantías transversales

- Sin red en el análisis; `tests/nonet` verde (FR-015).
- Sin IA en el núcleo; la prueba "corre sin IA" (spec 011) se mantiene (FR-015).
- Las soluciones siguen saliendo solo de plantillas versionadas; la verificación decide si aplican/existen,
  no inventa comandos (FR-017).
- Sin fuentes nuevas: disponibilidad de fix con OSV + avisos de distro + MSRC ya integrados (FR-016).
- Esquema aditivo 1.7.0: lectores 1.6.0 ignoran lo desconocido; consolidación de flota intacta.
