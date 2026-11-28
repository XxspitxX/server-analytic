# Contrato: protocolo consola ↔ broker (versión 1)

Es JSON por líneas sobre el stdin y el stdout del broker. Un solo cliente (la consola) y un
solo broker por sesión. El broker no tiene red y puede correr como root (research R1, R2).

```text
petición:  {"id": <int>, "op": "<operación>", "args": {...}}
respuesta: {"id": <int>, "ok": true, "result": {...}}
           {"id": <int>, "ok": false, "error": {"code": "<código>", "message": "<texto en español>"}}
```

**Reglas generales:**

- **Límites.** Una línea de petición tiene como máximo 1 MiB. Una línea mal formada, una
  operación desconocida o argumentos de más o de menos dan `bad_request`, sin efectos.
- **Orden.** Las peticiones se atienden en orden. `inspect` tiene un límite de 10 s
  (`timeout`).
- **Cierre.** Con EOF en stdin, el broker termina con código 0.
- **Salida.** El broker nunca escribe en stdout fuera del protocolo. Los avisos van a stderr,
  y la consola los muestra en su terminal.
- **Errores.** `code` puede ser:
  - `bad_request`;
  - `not_found`: reporte o huella;
  - `foreign_host`: acción local sobre un reporte de otro equipo;
  - `forbidden`: política;
  - `invalid`: validación;
  - `timeout`;
  - `internal`.

## Operaciones

### `hello`

- `args`: `{"protocol": 1}`.
- `result`:

  ```json
  {"protocol": 1, "host_id": "…", "hostname": "…", "elevated": true,
   "user": "<usuario real>", "tool_version": "…", "policies": {"ai": true}}
  ```

  `policies.ai = false` si existe `no-console-ai`.

Si el `protocol` no coincide, devuelve `bad_request`, y la consola termina.

### `reports.list`

- `args`: `{}`.
- `result`: `{"reports": [ {"id": "<carpeta>", "host_id", "hostname", "created_at",
  "schema_version", "totals": {"critical", "high", "medium", "low", "info"}, "readable": true}
  ]}`.

Es la lista de `<output-dir>/*/report.json`, de la más nueva a la más vieja. Si alguno no se
puede leer, aparece con `readable: false` y el motivo.

### `report.index`

- `args`: `{"id": "<carpeta>"}`. Debe salir de `reports.list`.
- `result`: `{"report": {...}, "index_gz_b64": "<base64(gzip(JSON [Índice…]))>",
  "fixes": [ {"id", "title", "mode", "findings", "max_severity", "state"} ]}`.

Data-model §5. Las marcas del equipo van superpuestas en el campo `state`.

### `finding.get`

- `args`: `{"id": "<carpeta>", "fp": "<fingerprint>"}`.
- `result`: `{"finding": <Finding completo del reporte, con operator_mark superpuesta>,
  "fix": <Fix del plan o null>}`.

### `inspect`

- `args`: `{"id", "fp"}`.
- **Precondición.** El `host_id` del reporte es el de este equipo. Si no, devuelve
  `foreign_host`.
- `result`: `inspect.Result` (data-model §6).
- Registra el evento `inspect`.

### `mark.set`

- `args`: `{"id", "fp", "kind": "false_positive|accepted", "reason": "<entre 3 y 500
  caracteres>"}`.
- **Validación:**
  - `kind` debe ser uno de los dos valores;
  - el motivo no puede tener caracteres de control;
  - la huella debe existir en el reporte;
  - el `host_id` del reporte debe ser el del equipo (`foreign_host`).

  Si el hallazgo es de un archivo, el broker toma el `sha256` del reporte. El que manda la
  consola nunca se usa.
- `result`: `{"mark": Mark}`.
- Escribe `marks.json` y registra el evento `mark`.

### `mark.unset`

- `args`: `{"id", "fp"}`.
- `result`: `{"removed": true|false}`.
- Registra el evento `unmark`.

### `marks.list`

- `args`: `{}`.
- `result`: `{"marks": [Mark]}`, solo las de este equipo.

### `report.diff`

- `args`: `{"prev": "<id>", "curr": "<id>"}`. Ambos reportes deben ser del mismo `host_id`.
- `result`: `rs.Diff`, con `findings.Diff`.

### `local.check`

Se pide antes de una acción local de la consola: abrir una carpeta o una terminal, o iniciar
la sesión guiada.

- `args`: `{"id", "fp"?, "fix_id"?, "path"?}`.
- **Validación:**
  - el `host_id` del reporte debe ser el del equipo;
  - `path` debe ser una de las rutas del hallazgo o de la solución en el reporte, nunca una
    ruta libre;
  - la ruta debe ser absoluta y sin caracteres de control.
- `result`: `{"path": "<ruta validada>", "exists": bool, "nearest": "<carpeta existente más
  cercana>", "command": "<comando sugerido del reporte o \"\">", "fix_id": "<validado>",
  "host_id": "…"}`.

El broker no abre nada. Solo valida y devuelve los valores salidos del reporte. Así una
consola comprometida no puede elegir rutas ni comandos libres.

### `audit`

La consola registra las acciones que ejecuta ella misma.

- `args`: `{"event": "open_folder|open_terminal|start_steps|ai_query|console_start|console_stop",
  "report"?, "fp"?, "fix_id"?, "path"?, "detail"?, "result", "error"?}`.
- **Validación:**
  - el evento debe ser uno de la lista;
  - los textos tienen como máximo 2 KiB y ningún carácter de control;
  - `detail` de `ai_query` solo admite `provider`, `model`, `remote` y `bytes_sent`.
- `result`: `{}`.

## Lo que el protocolo NO tiene

No hay ninguna operación para:

- ejecutar comandos;
- aplicar soluciones;
- escribir archivos fuera de `marks/` y `console/`;
- leer rutas libres del disco;
- cambiar la configuración del sistema.

Agregar una exige enmendar este contrato y pasar una revisión de seguridad (Principio VII).
