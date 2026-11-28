# Contract: acción "Resolver" (010)

"Resolver" sigue las reglas de la constitución (I "botón del reporte" y III): copia o muestra un comando,
o abre el enlace propio `server-analytic://fix/<FIX-ID>?host=<host_id>` para abrir una terminal con la
vista previa de la solución. **Nunca aplica nada por sí solo.** El objetivo de esta feature es que en
Linux funcione de verdad y nunca falle en silencio.

## Comportamiento

| Estado | Resultado requerido |
|---|---|
| Se pulsa "Resolver" (cualquier caso) | **Siempre** copia/muestra el comando exacto con feedback visible (respaldo primario, FR-005) |
| Enlace registrado en este equipo + reporte de este host | Además, abre una terminal con la vista previa de la solución (sesión paso a paso); no aplica nada (FR-005) |
| Manejador no registrado o falla al abrir | Aviso claro de que el enlace no está disponible + el comando a copiar + el comando para registrarlo (`./run.sh fix --register-link`, sin sudo) (FR-006, FR-007) |
| Reporte de otro equipo (host_id distinto) | No intenta abrir nada; muestra el comando para el equipo correcto (FR-008) |
| Sin terminal / sin escritorio | Igual muestra el comando a copiar; nunca queda sin respuesta (FR-005, SC-003) |

## Registro del manejador (Linux)

- Registrar el enlace es una **acción explícita del operador** (`fix --register-link`), nunca
  automática (Principio III, integraciones de escritorio).
- El registro DEBE quedar asociado de forma fiable (archivo `.desktop` + `mimeapps.list`) y DEBE poder
  deshacerse con el comando inverso, informando qué archivos tocó.
- DEBE existir una forma de **diagnosticar** el estado del enlace (registrado / no registrado) para que
  el operador sepa por qué "Resolver" abrió o no la terminal.

## Garantías (constitución)

- No ejecuta ni aplica la solución: solo abre la vista previa de la sesión guiada; aplicar exige las
  salvaguardas del Principio III (confirmación escrita del ID, etc.).
- El ID (`FIX-` + 6 hex en mayúsculas) y el `host_id` (64 hex) se validan antes de abrir; un host que no
  coincide se niega a abrir (constitución I).
- El reporte sigue sin ejecutar nada por sí mismo; "Resolver" solo copia un comando o navega al enlace
  propio registrado.

## Feedback (FR-007, SC-003)

- Cada pulsación produce un resultado visible: `opened`, `copied`, `other_host` o `link_unavailable`
  (ver data-model). En el 100 % de los casos hay una acción observable; nunca "no pasa nada".
