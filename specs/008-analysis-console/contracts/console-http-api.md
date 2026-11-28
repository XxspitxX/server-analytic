# Contrato: API HTTP de la consola (página ↔ consola)

La consola escucha solo en loopback. Todas las respuestas llevan las cabeceras de seguridad de
research R3: CSP estricto, `nosniff`, `no-referrer` y `no-store`. Nunca responden cabeceras
CORS.

## Autenticación

| Paso | Petición | Respuesta |
|---|---|---|
| 0 | `GET /` sin sesión | Página de emparejamiento: pide el código que aparece solo en la terminal (research R17). El navegador se abre en `/`, sin token. |
| 1a | `POST /pair {"code":"1234-5678"}` | Si el código es correcto y no se usó: crea la cookie `sa_session` (`HttpOnly`, `SameSite=Strict`) y anula el código y el token. Cinco códigos incorrectos cierran la consola. |
| 1b | `GET /auth?t=<token de arranque>` | La URL que solo se imprime en la terminal. Si el token es válido y no se usó: crea la cookie, anula el token y el código, y responde 303 a `/`. Si no: 401 con "Enlace vencido: inicie la consola de nuevo." |
| 2 | `GET /api/session` | `{csrf, hostname, host_id, elevated, ai: {name, model, remote, reachable} \| null, idle_minutes}` |

**Toda petición** (las de `/`, `/pair`, `/auth` y `/static/` no necesitan sesión, pero sí `Host` y `Origin` válidos):

1. Debe tener un `Host` válido (`127.0.0.1:<port>`, `[::1]:<port>` o `localhost:<port>`).
   Si no, responde 421.
2. Si trae `Origin`, debe ser uno de esos hosts. Si no, responde 403.
3. Debe tener la cookie `sa_session` válida. Si no, responde 401 con cuerpo vacío.
4. Si es POST, debe tener `X-SA-CSRF` = `csrf`. Si no, responde 403.

Cada petición que no es el latido renueva la actividad.

## Recursos estáticos

`GET /` (consola o página de emparejamiento) y `GET /static/<archivo>`: los archivos embebidos, sin listado. El índice comprimido va aparte: `GET /api/report/index?id=` con `Content-Encoding: gzip`.

## Lectura

| Método y ruta | Cuerpo y parámetros | Respuesta |
|---|---|---|
| `GET /api/reports` | | `broker reports.list` |
| `GET /api/report?id=` | | `{report, fixes}` más el índice en `application/json` con `Content-Encoding: gzip` |
| `GET /api/finding?id=&fp=` | | `broker finding.get` |
| `GET /api/diff?prev=&curr=` | | `broker report.diff` |
| `GET /api/marks` | | `broker marks.list` |
| `GET /api/ai/status` | | estado del proveedor (data-model §7) o `null` |
| `POST /api/heartbeat` | `{}` | `{}`. No cuenta como actividad. |

## Acciones

| Método y ruta | Cuerpo | Efecto |
|---|---|---|
| `POST /api/inspect` | `{id, fp}` | `broker inspect`. Devuelve `inspect.Result`. |
| `POST /api/mark` | `{id, fp, kind, reason}` | `broker mark.set` |
| `POST /api/unmark` | `{id, fp}` | `broker mark.unset` |
| `POST /api/open-folder` | `{id, fp \| fix_id, path}` | Llama a `broker local.check`. Si es válido, `desktop.OpenFolder(path validada \| nearest)`. Luego `broker audit`. Responde `{opened: bool, path, message}`. |
| `POST /api/open-terminal` | `{id, fp \| fix_id, path}` | Llama a `broker local.check`, y la consola lanza la terminal con `here --dir <path> -- <command del broker>`. **El texto del comando siempre sale del reporte vía el broker, nunca del cuerpo de la petición.** Luego `broker audit`. |
| `POST /api/start-steps` | `{id, fix_id}` | Llama a `broker local.check` y luego a `desktop.OpenTerminal(exe, fix_id, host_id, outDir, dataDir)`. Luego `broker audit`. |
| `POST /api/ai/ask` | `{scope: "report" \| "finding" \| "fix", id, fp?, fix_id?, question, history: [{role, content}], include_inspect: bool}` | Ver la sección "IA". Responde un flujo SSE: `event: sent` (el JSON exacto de `messages`), `event: delta`, `event: done` o `event: error`. |
| `POST /api/fleet/load` | `multipart/form-data` con archivos JSON (como máximo 200, de 64 MiB cada uno) | La consola valida con `schemacheck` y responde `{view: fleet.View, rejected: [{file, reason}]}`. Los reportes viven en memoria, marcados como "de otro equipo" si su `host_id` no coincide. |

Si un reporte es de otro equipo, `open-folder`, `open-terminal`, `start-steps`, `inspect` y
`mark` responden 409 con `{code: "foreign_host", message: "…", command: "<comando para copiar>"}`.

## IA (`/api/ai/ask`)

1. Si no hay proveedor, o la política `no-console-ai` existe, responde 404.
2. Pide al broker la evidencia: `finding.get` y, si `include_inspect`, `inspect`, o la guía
   del `fix`. **No acepta evidencia enviada por la página.** La página solo manda la pregunta
   y el historial.
3. Enmascara todo con `redact.Mask`, igual que la pregunta y el historial.
4. Arma `messages`:

   ```text
   [system: instrucciones fijas]
   [historial recortado]
   [user: pregunta + bloque DATOS DEL SISTEMA ANALIZADO]
   ```

   Ver research R11.
5. Emite `event: sent` con ese `messages` y llama al proveedor con `stream: true`.
6. Reenvía los fragmentos como `event: delta`.
7. Al terminar, llama a `broker audit {event: ai_query, detail: {provider, model, remote,
   bytes_sent}}`.

**Garantía (SC-010).** Ninguna ruta de esta API recibe texto producido por la IA y lo usa como
comando, ruta, motivo de marca o ID. Los únicos campos que provocan acciones (`id`, `fp`,
`fix_id`, `path`, `kind`, `reason`) los valida el broker contra el reporte, y `reason` lo
escribe el operador en un campo propio. La página no ofrece ningún botón que lleve texto del
chat a esos campos.

## Errores

`{code, message}`, con el mensaje en español y estos estados:

| Estado | Significado |
|---|---|
| 400 | `bad_request` |
| 401, 403 | Autenticación |
| 404 | No encontrado |
| 409 | `foreign_host` |
| 413 | Demasiado grande |
| 422 | `invalid` |
| 502 | Proveedor de IA caído |
| 504 | Tiempo agotado |
| 500 | `internal` |
