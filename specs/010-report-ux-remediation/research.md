# Research: Reporte usable y remediación más detallada (010)

Sin incógnitas externas: el reporte es offline y autocontenido, y todos los datos ya existen en el
esquema 1.5.0. La investigación resuelve cómo paginar sin romper la garantía estática, por qué
"Resolver" "no hace nada" en Linux y cómo arreglarlo, y cómo presentar malware y remediación con el
modelo actual.

## R1 — Paginación/filtros/orden sin recursos externos (Principio I)

- **Decisión**: Implementar paginación, búsqueda, filtro (severidad/dominio/estado) y orden en
  **JavaScript embebido** sobre el DOM ya renderizado por el servidor, igual que el filtro de plan que
  ya existe (`#fsev/#fdom/#fq/#fmark`). El HTML trae todas las filas; el JS solo decide cuáles se
  muestran por página. Sin librerías, sin CDN, sin red.
- **Rationale**: Principio I exige un reporte estático y autocontenido. Reusar el patrón del filtro
  existente minimiza riesgo. Con el contenido completo en el DOM, el reporte sigue siendo legible sin
  JS (SC-006): sin JS se ve todo (paginación desactivada), no una página vacía.
- **Alternativas**: (a) cargar datos por fetch/paginar del servidor — rechazado: exige red y un
  servicio (viola Principio I); (b) truncar filas en el HTML — rechazado: escondería datos del reporte.

## R2 — Escala del DOM con miles de filas

- **Decisión**: Mantener el patrón "render completo + mostrar/ocultar por página". A ~7 500 hallazgos el
  DOM es grande pero manejable; la paginación muestra decenas por vez. Si el rendimiento de
  mostrar/ocultar fuera un problema, acotar el tamaño de página por defecto y evitar reflows (ocultar
  por `display:none`, como el filtro actual).
- **Rationale**: Simplicidad y legibilidad sin-JS por encima de micro-optimizar. Medir contra SC-002
  (< 1 s a filtrar/ordenar) en el reporte real.
- **Alternativas**: virtualización de filas — rechazado: complejidad alta y rompería la legibilidad
  sin JS.

## R3 — Por qué "Resolver" "no hace nada" en Linux y cómo arreglarlo

- **Hallazgo**: El botón copia el comando y, solo si el usuario activó "abrir terminal"
  (`localStorage sa-open-terminal`) y hay enlace, navega a `server-analytic://fix/...`. Si el manejador
  del esquema **no está registrado** (`./run.sh fix --register-link` no se corrió, o el `.desktop` /
  `mimeapps.list` no quedó asociado), el navegador abre la tienda de apps o no hace nada visible → la
  queja "me manda abrir xdg-open y no hace nada".
- **Decisión**: (1) Hacer el **respaldo de copiar el comando el comportamiento primario y siempre
  visible**: pulsar "Resolver" SIEMPRE copia/muestra el comando exacto con feedback claro, y *además*
  intenta abrir la terminal si el enlace está disponible. (2) Mejorar el mensaje cuando el enlace no
  está registrado: explicar en una línea que no está disponible y ofrecer el comando de registro
  (`./run.sh fix --register-link`, sin sudo) y el comando a copiar. (3) Revisar `register_linux.go` /
  `open.go` para que el registro quede asociado de forma fiable y añadir un diagnóstico
  (`fix --register-link --check` o salida que confirme el estado). El enlace nunca se registra solo
  (Principio III).
- **Rationale**: FR-005/FR-006/FR-007 y SC-003 ("nunca queda sin respuesta"). El valor está en que el
  operador siempre obtenga el comando, con o sin manejador.
- **Alternativas**: registrar el manejador automáticamente — rechazado: modifica la configuración del
  usuario sin consentimiento (Principio III, integraciones de escritorio).

## R4 — Detalle por incidente y comandos específicos (US3)

- **Decisión**: El detalle ampliable ya existe (`<details>` por hallazgo con la ficha). Enriquecerlo
  para asegurar, en Media+, los comandos concretos para el sistema detectado y la verificación que ya
  trae el modelo (`Remediation.Steps[].Command`, `Verification.Command`). Cuando `Remediation.Generic`
  sea verdadero (no hay plantilla específica), **mostrarlo explícitamente** ("sin comando específico
  para este sistema; guía general") en vez de un texto genérico silencioso (FR-011).
- **Rationale**: FR-009/FR-010/FR-011; Constitución IV. Los datos ya están; el trabajo es de
  presentación y de marcar la ausencia de comando específico.
- **Alternativas**: generar comandos nuevos en el reporte — rechazado: los comandos accionables salen
  de plantillas versionadas (Constitución III S4), no se inventan en la vista.

## R5 — Malware por confianza (US4)

- **Decisión**: Agrupar los hallazgos de malware en dos secciones de presentación: **"Malware
  confirmado"** (confianza `exact`/`signature`, o veredicto de acción) y **"Posible / heurístico —
  revisar"** (confianza `heuristic` o desconocida→heurística). Mostrar siempre la confianza y el motivo
  (`MalwareIntel.Confidence`, `Matches[].Engine/Rule`), ya disponibles vía `confLabel`. Nada se oculta
  ni se elimina de la detección (FR-013/FR-015). Mantener el marcado de falso positivo por la consola
  (spec 008) y resaltar en el reporte qué conviene revisar.
- **Rationale**: La decisión de clarificación: mostrar todo, etiquetado y separado. Quita el tono
  alarmista sin reducir cobertura (Principio V intacto).
- **Alternativas**: ocultar/colapsar baja confianza por defecto, o bajarla a Info — rechazadas por el
  operador (podrían esconder una amenaza real de la vista).

## R6 — Legibilidad sin JavaScript (SC-006) y escape (Principio VII)

- **Decisión**: Como el HTML trae todo el contenido, sin JS el reporte se ve completo (paginación y
  filtros inertes). Todos los datos del sistema analizado se siguen escapando con `html/template`
  (contexto HTML), y los elementos interactivos nuevos no introducen `innerHTML` con datos sin escapar.
  Añadir/мantener una prueba de escape para los nuevos nodos (Principio VII, "escape de los datos del
  sistema analizado en la página").
- **Rationale**: SC-006 y la puerta de seguridad del reporte (Principio VII, Flujo de Desarrollo).
- **Alternativas**: construir filas por JS desde datos embebidos — rechazado: más riesgo de XSS y
  rompe el sin-JS.

## R7 — Sin cambio de esquema

- **Decisión**: No tocar `pkg/reportschema`. Las señales de presentación (grupo de confianza, "solo
  guía genérica") se derivan en `report.BuildView`, no se serializan. `SchemaVersion` sigue en 1.5.0.
- **Rationale**: Nada de lo pedido requiere datos nuevos en el JSON; mantener el esquema estable evita
  un bump innecesario y conserva la consolidación de flota (Principio VI).
- **Alternativas**: añadir campos de presentación al JSON — rechazado: innecesario y ensucia el
  contrato.
