# Contract: interfaz del reporte HTML (010)

El reporte sigue siendo un archivo HTML **estático y autocontenido** (Principio I): CSS y JavaScript
embebidos, sin recursos externos ni red. Este contrato define el comportamiento de la UI; la forma
exacta del DOM se fija en la implementación.

## Paginación (FR-001)

| Estado | Comportamiento requerido |
|---|---|
| Tabla/lista con más filas que el tamaño de página | Muestra una página; controles anterior/siguiente e ir a página |
| Última/primera página | Los controles de borde quedan inertes (no navegan fuera de rango) |
| Tabla con una sola página o vacía | Los controles de paginación se ocultan o quedan inertes |
| Cambia filtro/búsqueda/orden | La paginación se recalcula sobre el conjunto resultante |

## Buscar / filtrar / ordenar (FR-002)

| Acción | Resultado |
|---|---|
| Escribir en el buscador | Muestra solo filas que contienen el texto (subcadena, sin may/min), repaginado |
| Filtrar por severidad/dominio/estado | Muestra solo las filas que cumplen; combinable con búsqueda |
| Pulsar encabezado de columna | Ordena por esa columna; volver a pulsar invierte la dirección |
| Sin coincidencias | Mensaje claro de "sin resultados", sin romper la página |

## Navegación rápida (FR-003)

- El reporte ofrece un índice o saltos a las secciones y al plan de soluciones, de modo que llegar a
  cualquier acción tome ≤ 2 interacciones (SC-001) sin scroll interminable.

## Detalle por incidente (FR-009, FR-010, FR-011)

| Entrada | Salida |
|---|---|
| Expandir un hallazgo | Muestra evidencia, riesgo, pasos ordenados, verificación y referencias, en el mismo reporte |
| Hallazgo Media+ con plantilla específica | Muestra comandos concretos para el sistema detectado + comando de verificación |
| Hallazgo con remediación genérica (`Remediation.Generic`) | Indica explícitamente "sin comando específico para este sistema; guía general" |

## Malware por confianza (FR-012, FR-013, FR-015)

| Entrada | Salida |
|---|---|
| Hallazgo de malware | Muestra nivel de confianza + motivo (hash/heurística/ruta/firma) |
| Confianza `exact`/`signature` o con veredicto de acción | Sección "Malware confirmado" |
| Confianza `heuristic` o desconocida | Sección "Posible / heurístico — revisar", etiquetado, sin tono de amenaza confirmada |
| Cualquier agrupación | No elimina ni reclasifica el hallazgo en el JSON ni reduce la detección |

## Respaldo sin JavaScript (FR-004, SC-006)

- Todo el contenido (todas las filas, todos los detalles, ambas secciones de malware) está presente en
  el HTML servido. Sin JavaScript: el reporte se ve completo; la paginación, los filtros y el orden
  quedan inertes. Nunca una página vacía ni contenido escondido tras scripts.

## Seguridad (Principio VII)

- Todos los datos del sistema analizado se escapan en contexto HTML. Los elementos interactivos nuevos
  no construyen nodos con datos sin escapar (sin `innerHTML` de datos del sistema). Hay prueba de
  escape para los nodos nuevos.
