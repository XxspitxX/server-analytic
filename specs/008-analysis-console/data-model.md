# Data Model: Consola de análisis interactiva (spec 008)

Esquema del reporte: **1.3.0 → 1.4.0**. Todos los campos nuevos son opcionales.

## 1. Report schema 1.4.0: evidencia nueva de un hallazgo

| Campo en `evidence` | Tipo | Reglas |
|---|---|---|
| `operator_mark` | `OperatorMark`, opcional | Solo si una marca vigente del equipo coincide con la huella y, en los archivos, con el `sha256` actual. Con este campo, `severity = info` y el hallazgo no entra en el plan. |
| `original_severity` | string | Ya existe (spec 007). Se fija cuando `operator_mark` baja la severidad. |
| `operator_mark_expired` | `ExpiredMark`, opcional | La huella coincide, pero el `sha256` actual es distinto del marcado. La severidad no cambia. |

### OperatorMark

| Campo | Tipo | Reglas |
|---|---|---|
| `kind` | string | `false_positive` \| `accepted` |
| `reason` | string | Entre 3 y 500 caracteres, sin caracteres de control. Lo escribe el operador. |
| `by` | string | Usuario del sistema que marcó. Es el usuario real detrás de `sudo` (`SUDO_USER`), si existe. |
| `at` | string | RFC 3339, UTC. |

### ExpiredMark

Tiene los campos de `OperatorMark` más `sha256_marked` (string, 64 hexadecimales).

## 2. Marca (almacenamiento local, `<data-dir>/marks/marks.json`)

```json
{ "version": 1, "marks": [ Mark, ... ] }
```

| Campo | Tipo | Reglas |
|---|---|---|
| `host_id` | string | 64 hexadecimales en minúsculas. Una marca de otro host se ignora. |
| `fingerprint` | string | La huella del hallazgo (`Finding.fingerprint`). |
| `sha256` | string, opcional | Solo en los hallazgos de archivo, con la `evidence.sha256` del momento de marcar. Si falta, la marca vale por la huella. |
| `rule_id` | string | Informativo, para mostrar. |
| `title` | string | Informativo. |
| `kind`, `reason`, `by`, `at` | igual que `OperatorMark` | |

- **Unicidad.** Hay como máximo una marca por (`host_id`, `fingerprint`). Marcar de nuevo
  reemplaza la anterior, y queda registrado.
- **Deshacer.** Quita la entrada y registra `unmark`.
- **Archivo.** Permisos `0600`, escritura atómica, protegido con el lock de `outfs`. Si el
  archivo está corrupto, se trata como "sin marcas", se avisa en la consola y en `scan`, y no
  se sobrescribe sin una copia `.bak`.

### Estados de un hallazgo en la consola (columna "estado")

```text
open ──marcar FP──▶ false_positive ──deshacer──▶ open
open ──aceptar────▶ accepted ───────deshacer──▶ open
false_positive / accepted ──(scan: el sha256 cambió)──▶ expired
expired ──marcar de nuevo──▶ false_positive / accepted
```

## 3. Registro de la consola (`<data-dir>/console/actions.ndjson`)

Es append-only, con permisos `0600`. Usa el formato de `apply.Attempt` en lo común.

| Campo | Tipo | Reglas |
|---|---|---|
| `at` | string | RFC 3339. |
| `user` | string | Usuario real. |
| `session` | string | Identificador aleatorio de la sesión de consola. No es el token. |
| `event` | string | `console_start`, `console_stop`, `mark`, `unmark`, `open_folder`, `open_terminal`, `start_steps`, `inspect`, `ai_query`. |
| `report` | string, opcional | ID del reporte (carpeta). |
| `fingerprint` / `fix_id` | string, opcional | |
| `path` | string, opcional | Ruta abierta. |
| `detail` | object, opcional | Depende del evento. `ai_query`: `{provider, model, remote, bytes_sent}`, nunca el contenido. `console_stop`: `{reason}`. |
| `result` | string | `ok`, `refused` o `failed`. |
| `error` | string, opcional | |

## 4. Sesión de consola (memoria del front)

| Campo | Descripción |
|---|---|
| `id` | 16 bytes aleatorios. Solo sirve para el registro. |
| `port` | El puerto de loopback. |
| `bootstrap_token` | 32 bytes. Vale una sola vez y se anula al usarlo. |
| `session_cookie` | 32 bytes. Se compara en tiempo constante. |
| `csrf` | 32 bytes. Se entrega en `/api/session`. |
| `started_at`, `last_activity`, `last_heartbeat` | Sirven para la inactividad y el latido (research R4). |
| `idle` | Duración (30 min por defecto). |
| `broker` | El pipe, el PID y si corre con privilegios (`elevated`). |
| `ai` | El proveedor activo, o `null`, y su estado. |
| `foreign_reports` | Los reportes cargados por el operador para la flota, en memoria. |

## 5. Índice de un reporte (broker → página)

| Campo | Tipo | Origen |
|---|---|---|
| `fp` | string | `fingerprint` |
| `rule` | string | `rule_id` |
| `title` | string | |
| `sev` | int 0–4 | severidad (Info…Crítica) |
| `dom` | string | dominio |
| `path` | string | `evidence.path`, `component.location` o `file` |
| `pkg` | string | paquete o dependencia |
| `proc` | string | nombre del proceso, si lo hay |
| `fix` | string | ID de la solución del plan, si lo hay |
| `mode` | string | `apply` \| `guide` \| `""` |
| `kev` | bool | explotación conocida |
| `test` | bool | `test_fixture` |
| `mconf` | string | confianza del malware (006) |
| `mverd` | string | veredicto del malware (006) |
| `state` | string | `open` \| `false_positive` \| `accepted` \| `expired` (con las marcas superpuestas) |

Va acompañado de `report` = `{id, host_id, hostname, os, created_at, schema_version,
tool_version, same_host: bool, elevated_read: bool}`.

## 6. Comprobación en vivo (`inspect.Result`)

| Campo | Tipo | Descripción |
|---|---|---|
| `at` | string | Hora de la comprobación. |
| `fingerprint` | string | |
| `file` | `{path, exists, size, mode, owner_user, mtime, sha256, sha256_report, changed: bool}` | `exists = false`: borrado o movido. |
| `owner` | `rs.FileOwner` \| null | Con `integrity` `ok`, `modified` o `unknown` (006). |
| `signature` | `{status: valid\|invalid\|unsigned\|not_applicable\|unknown, signer, detail}` | |
| `processes` | `[ {pid, ppid, user, started_at, cpu_pct, rss_bytes, exe, cmdline (enmascarada), deleted, via: exe\|arg\|open_file, parents: [ {pid, name, exe, user} ] } ]` | |
| `network` | `[ {pid, proto, local, remote, state, public_remote: bool, exposed: bool} ]` | |
| `persistence` | `[ {mechanism, location, line (enmascarada)} ]` | |
| `diff` | `[ {kind: hash_changed\|file_missing\|process_new\|process_gone\|conn_new\|persist_new\|persist_gone, text} ]` | Con el texto en español. |
| `incomplete` | `[ {area: processes\|network\|open_files\|file\|persistence\|signature, reason} ]` | Lo que no se pudo ver (FR-020). |
| `signals` | `[Signal]` | |
| `suggestion` | `{verdict: confirmed\|likely_false_positive\|undecided, reasons: [string]}` | Reglas de research R8. |

### Signal

| Campo | Tipo | Reglas |
|---|---|---|
| `id` | string | Estable, por ejemplo `owned_intact`, `temp_exec`, `public_conn`. |
| `direction` | `+` \| `-` | A favor (+) o en contra (−) de que sea malware. |
| `weight` | int | El de la tabla R8. `decisive` es un bool aparte. |
| `text` | string | En español. Los datos del sistema van como texto y nunca se interpretan. |
| `source` | `report` \| `live` | |

## 7. Configuración de la consola (YAML)

Ver contracts/console-config.md. Entidades:

- `console`: `idle-minutes` (int, entre 5 y 480, 30 por defecto), `port` (int, entre 0 y
  65535, 0 = libre), `open-browser` (bool, `true` por defecto).
- `ai.provider`: string. Vacío = sin IA. Debe existir en `ai.providers`.
- `ai.context-chars`: int, entre 2 000 y 200 000 (24 000 por defecto).
- `ai.providers.<name>` (`Provider`):

| Campo | Tipo | Reglas |
|---|---|---|
| `transport` | string | Solo `openai` (compatible con OpenAI). |
| `base-url` | string | `http` o `https`, sin usuario ni contraseña en la URL. Si termina en `/v1`, no se duplica. |
| `model` | string | Vacío = el primero de `/v1/models`. |
| `connect-timeout-millis` | int | Entre 100 y 60 000 (5 000 por defecto). |
| `read-timeout-millis` | int | Entre 1 000 y 600 000 (60 000 por defecto). |
| `temperature` | float, opcional | Entre 0 y 2. |
| `max-tokens` | int, opcional | Entre 16 y 32 768. |
| `seed` | int, opcional | |
| `options` | map, opcional | Se agrega tal cual al cuerpo de `/chat/completions`. No puede pisar `model`, `messages` ni `stream`. |
| `allow-remote` | bool | `false` por defecto. Hace falta si alguna IP resuelta no es loopback ni privada. |
| `api-key-env` | string, opcional | Nombre de una variable de entorno con la clave. La clave nunca va en el YAML. |

### Estado del proveedor (sesión)

`{name, base_url, model, remote: bool, reachable: bool, models: [string], error}`

## 8. Consulta a la IA (memoria de la página)

| Campo | Descripción |
|---|---|
| `scope` | `report` \| `finding:<fp>` \| `fix:<id>` |
| `question` | El texto del operador. |
| `sent` | El JSON exacto de `messages` enviado, ya enmascarado. Se muestra en "Datos enviados". |
| `answer` | El texto de la respuesta. Sus bloques de código se marcan como `unverified_command`. |
| `error` | Tiempo agotado, servidor caído, modelo inexistente, etc. |

No se persiste. El registro solo guarda `ai_query` con el proveedor, el modelo, si es remoto y
los bytes enviados.

## 9. Relaciones

```text
Report (JSON, 1.4.0) ──fingerprint──▶ Mark (marks.json, por host)
Report.finding ──fp──▶ inspect.Result (en vivo, no se guarda)
inspect.Result ──▶ Signals ──▶ Suggestion
Session ──pipe──▶ Broker (lee reportes, marcas, inspect, registro)
Session ──HTTP──▶ página (índice, detalle, acciones)
Session ──HTTP (opcional)──▶ Provider de IA (contexto enmascarado)
```
