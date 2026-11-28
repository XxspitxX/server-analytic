# Data Model: Botón "Resolver"

## Enlace (LinkRequest)

| Campo | Regla |
|-------|-------|
| `url` | Exactamente `^server-analytic://fix/(FIX-[0-9A-F]{6})/?\?host=([0-9a-f]{64})$` |
| `fix_id` | `FIX-` + 6 hexadecimales en mayúsculas |
| `host_id` | 64 hexadecimales en minúsculas (el `host.host_id` del reporte) |

Estados de una solicitud:

```text
recibida → (forma inválida) → descartada (link.log, no se abre nada)
recibida → terminal abierta → (host ≠ equipo) → rechazada (mensaje + Enter)
                            → (misma solución ya abierta) → rechazada (mensaje + Enter)
                            → vista de la solución (fix <ID> --wait) → [Apply: preview → confirmado | cancelado]
```

Lo aplicado o cancelado queda en `<data-dir>/fixes/actions.ndjson` (registro de Apply,
funcionalidad 003).

## Registro del enlace (LinkRegistration): `~/.local/share/server-analytic/link-registration.json` (0600)

| Campo | Tipo | Regla |
|-------|------|-------|
| `created_files` | []string | Rutas absolutas creadas (el `.desktop` y, si no existía, `mimeapps.list`) |
| `mimeapps_path` | string | `~/.config/mimeapps.list` (o `$XDG_CONFIG_HOME/mimeapps.list`) |
| `added_line` | string | `x-scheme-handler/server-analytic=server-analytic-fix.desktop;` |
| `mimeapps_existed` | bool | Si existía antes del registro |
| `previous_line` | string? | La línea predeterminada anterior para el esquema, si había otra aplicación (se restaura al quitar el registro) |
| `exec` | string | El `Exec=` escrito (binario, output-dir y data-dir) |
| `registered_at` | RFC3339 | |

Reglas:

- **Registrar dos veces**: actualiza el `.desktop` (por ejemplo, con otra ruta del binario) sin
  duplicar la línea.
- **Quitar el registro**:
  - borra los `created_files`;
  - quita exactamente `added_line` de `mimeapps.list` si existía antes;
  - borra el registro.
- **Otra aplicación ya es la predeterminada** para `x-scheme-handler/server-analytic`: se
  reemplaza solo esa línea, se guarda la anterior en `previous_line` y se restaura al quitar el
  registro.

## Botón en el HTML

| Dato | Origen |
|------|--------|
| `data-fix-command` | `fix.fix_command` (respaldo para copiar) |
| `data-fix-link` | `server-analytic://fix/<fix.id>?host=<report.host.host_id>` |

Sin `data-fix-link` (el botón solo copia) en estos casos:

- reportes legacy;
- `fix_command` vacío;
- `host.os_family != linux` (FR-008).
