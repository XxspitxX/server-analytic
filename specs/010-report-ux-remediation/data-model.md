# Data Model: Reporte usable y remediación más detallada (010)

**Sin cambios de esquema.** `pkg/reportschema` `SchemaVersion` sigue en **1.5.0**. Esta feature es de
presentación: las entidades siguientes son del **modelo de vista** (`report.BuildView`) y del estado de
cliente (JavaScript embebido), no del reporte JSON. Nada de esto se serializa ni viaja al JSON.

## Entidad: Vista de tabla (estado de cliente)

El estado de presentación de una tabla o lista del reporte. Efímero, de lado del cliente.

| Campo | Tipo | Notas |
|---|---|---|
| page | int | página actual (1..N) |
| page_size | int | filas por página; valor por defecto razonable (decenas) |
| query | string | texto de búsqueda (subcadena, sin distinción de may/min) |
| filters | {severity, domain, status} | filtros activos (reusa el patrón del filtro de plan actual) |
| sort | {column, dir} | columna y dirección de orden |

Reglas: no modifica los datos, solo qué filas se muestran. Sin JS, el estado no aplica y se ve todo
(FR-004/SC-006). Las filas ocultas siguen en el DOM (no se eliminan).

## Entidad: Grupo de confianza de malware (vista)

Clasificación de presentación de un hallazgo de malware, derivada de `MalwareIntel` existente.

| Campo | Tipo | Derivación |
|---|---|---|
| group | enum | `confirmed` si `Confidence ∈ {exact, signature}` o hay veredicto de acción; si no, `heuristic` |
| confidence_label | string | etiqueta en español de `MalwareIntel.Confidence` (`confLabel`) |
| reason | string | motivo visible: `Matches[].Engine/Rule`, ruta, familia |

Reglas: la agrupación es solo de presentación; **no elimina ni reclasifica** el hallazgo en el JSON ni
en la detección (FR-015). `Confidence` desconocida → `heuristic` (nunca `confirmed`).

## Entidad: Señal de remediación (vista)

Derivada de `Finding.Remediation` y `Finding.Verification` existentes.

| Campo | Tipo | Derivación |
|---|---|---|
| has_specific_command | bool | verdadero si hay `Remediation.Steps[].Command` y `Remediation.Generic == false` |
| verification_command | string? | `Verification.Command` si existe |
| generic_notice | bool | verdadero si `Remediation.Generic` — se muestra "sin comando específico para este sistema" (FR-011) |

## Entidad: Resultado de "Resolver" (comportamiento de cliente)

El desenlace de pulsar "Resolver" (ver `contracts/resolve-action.md`).

| Valor | Cuándo |
|---|---|
| `opened` | enlace registrado en este equipo + reporte de este host → abre la terminal guiada |
| `copied` | siempre: el comando se copió/mostró (respaldo primario, FR-005) |
| `other_host` | el reporte pertenece a otro equipo → solo muestra el comando del equipo correcto (FR-008) |
| `link_unavailable` | se intentó abrir y el manejador no está registrado → aviso + comando + cómo registrar (FR-006) |

## Relaciones

- Una **Vista de tabla** se aplica sobre las filas ya renderizadas por el servidor (hallazgos, dominios,
  vínculos de la ficha de malware).
- El **Grupo de confianza** y la **Señal de remediación** se calculan en `BuildView` a partir del
  `Finding`/`MalwareIntel` existentes; no persisten.
- El **Resultado de "Resolver"** reusa `fixLink` y la sesión paso a paso (specs 004/005); no cambia el
  esquema.

## Validación

- Ningún campo nuevo en el JSON; `schemas/report.schema.json` sin cambios; los golden 1.5.0 siguen
  válidos.
- Grupo de malware ∈ {confirmed, heuristic}; desconocido ⇒ heuristic.
- Toda cadena de datos del sistema analizado se escapa en contexto HTML (Principio VII).
