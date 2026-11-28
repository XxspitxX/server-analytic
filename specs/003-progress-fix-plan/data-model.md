# Data Model: Barra de progreso y plan de soluciones

## Fix (solución) — `pkg/reportschema/fixplan`

| Campo | Tipo | Regla |
|-------|------|-------|
| `id` | string | `FIX-` + 6 caracteres hexadecimales en mayúsculas de `sha256(key)`; estable entre análisis |
| `key` | string | clave de agrupación (research R4), p. ej. `pkg:debian:openssl` |
| `action` | enum | `upgrade`, `reinstall`, `update_dependency`, `reinstall_dependency`, `quarantine`, `close_port`, `edit_config`, `upgrade_os`, `reboot`, `manual` |
| `target` | objeto | `{kind: package\|dependency\|file_set\|port\|config\|system, name, ecosystem?, location?, paths?[], port?, proto?}` |
| `title` | string | una línea, p. ej. `Actualizar openssl a 3.0.15` (contenido en español) |
| `to_version` | string? | solo en `upgrade` y `update_dependency`: la mayor `fixed_version` del grupo (FR-009); nulo si no hay corrección publicada |
| `severity` | enum | la peor severidad del grupo |
| `score` | int 0-100 | la mayor `priority_score` del grupo |
| `counts` | objeto | `{critical, high, medium, low, info, total}` |
| `fingerprints` | []string | los hallazgos cubiertos (≥ 1) |
| `domains` | []string | los dominios de esos hallazgos (para el re-análisis) |
| `requires_admin`, `requires_reboot` | bool | OR de los pasos |
| `applyable` | bool | verdadero solo si la acción y la familia tienen implementación de Apply probada (R5) |
| `guide_only_reason` | string? | obligatorio si `applyable` es falso (en inglés, para la UI) |
| `fix_command` | string | lo que copia el botón del HTML, p. ej. `sudo ./run.sh fix FIX-3A9C1E` |

Invariantes:

- Todo hallazgo con severidad ≥ media pertenece a exactamente una solución (FR-011).
- Dos soluciones nunca comparten un fingerprint.
- Orden: severidad ↓, score ↓, `counts.total` ↓, id ↑ (FR-010).

## FixPlan

| Campo | Tipo | Regla |
|-------|------|-------|
| `fixes` | []Fix | ordenadas |
| `totals` | objeto | `{fixes, findings_covered, by_severity}` |
| `previous_scan_id` | string? | el análisis anterior del mismo host, si existe |
| `recap` | objeto? | `{resolved: [{id, findings}], pending: [id], new: [id]}` (FR-016) |

Va en `report.json` como `fix_plan` (esquema 1.1.0, opcional y aditivo).

## FixState (marcas del operador) — `<data-dir>/fixes/state.json` (0600)

`{ "<FIX-ID>": { "status": "done"|"skip", "at": "<RFC3339>", "scan_id": "<id>" } }`

Estado mostrado por solución:

| Marca | ¿Sigue presente en el análisis actual? | Estado |
|-------|----------------------------------------|--------|
| (ninguna) | sí | `pending` |
| `skip` | sí | `skipped` |
| `done` | sí | `marked done but still detected` (FR-017) |
| cualquiera | no | `resolved` (desaparece de la lista principal y aparece en la recapitulación) |

## ApplyAttempt (registro) — `<data-dir>/fixes/actions.ndjson` (0600, solo se agregan líneas)

| Campo | Tipo |
|-------|------|
| `ts`, `user`, `host_id`, `scan_id`, `fix_id`, `action` | string |
| `steps` | `[{argv: []string, exit_code: int, output_tail: string, duration_ms: int}]` |
| `outcome` | `applied` \| `failed` \| `cancelled` \| `refused` (Apply deshabilitado, sin TTY o validación fallida) |
| `refused_reason` | string? |
| `verification` | `{passed: bool, detail: string}`? |
| `rescan` | `{resolved: int, total: int, domains: []string}`? (en memoria; no genera un análisis en el historial) |
| `quarantine` | `[{original_path, sha256, mode, stored_as}]`? |

Transiciones de un intento:

```text
requested → (TTY y apply habilitado) → preview
preview → (escribe el ID exacto) → running   | (otra cosa) → cancelled
running → (todos los pasos OK) → verifying   | (paso falla) → failed
verifying → rescan → applied
```

## Progreso (evento `progress`, live-events v1.1)

Campos nuevos (opcionales):

- `percent` (0-100, monótono por análisis);
- `eta_ms` (ausente mientras dice "estimating…");
- `current_domain`.

Pesos y totales (research R1):

- `weights[d]` sale de `domains[d].duration_ms` del último `report.json` del historial, o de la
  tabla por defecto;
- `est_total[d]` sale de `domains[d].items` anterior si el dominio no informa su total.
