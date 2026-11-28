# Contract: `report.json` 1.1.0, HTML y eventos de progreso

## `report.json` → `schema_version: "1.1.0"`

Se agrega una propiedad opcional `fix_plan` en la raíz. Su forma está en
[data-model.md](../data-model.md) (FixPlan / Fix). Cambio en el esquema
`schemas/report.schema.json`:

- `schema_version` acepta `^1\.\d+\.\d+$` (sin cambios).
- `properties.fix_plan`: objeto con `fixes` (array de `$defs/fix`), `totals`,
  `previous_scan_id` (string|null) y `recap` (objeto|null).
- `$defs/fix`:
  - requeridos: `id` (`^FIX-[0-9A-F]{6}$`), `action`, `title`, `severity`, `counts`,
    `fingerprints` (minItems 1), `applyable` y `fix_command`;
  - si `applyable = false`, `guide_only_reason` es requerido.

Compatibilidad:

- `fleet` ya acepta 1.x.
- Los reportes 1.0.0 siguen siendo válidos: `fix_plan` es opcional.
- El flavor legacy emite `fix_plan` sin `owners` (no detecta malware), con `fix_command: ""`, `applyable=false` y `guide_only_reason: "legacy binary: guide only"`. `fix_command` vacío solo se admite si `applyable=false`.

## `report.html`

- Hay una sección nueva "Plan de soluciones" antes del detalle de hallazgos, con una tarjeta por
  solución:
  - el título;
  - la insignia de severidad;
  - "resuelve N hallazgos";
  - los pasos y la verificación;
  - la marca `aplicable` o `solo guía`;
  - el botón **Fix**.
- Cada hallazgo del detalle tiene el botón **Fix** de su solución.
- El botón **Fix** copia `fix_command` al portapapeles (`navigator.clipboard.writeText`). Si no
  está disponible, selecciona el texto en un `<code>`. Debajo muestra: `Pegue este comando en la
  terminal del servidor: verá los comandos y deberá confirmar antes de que se aplique nada.`
- Restricciones (Principio I): la página no hace peticiones, no tiene formularios que envíen
  datos ni enlaces a `localhost`. El JS es inline y la CSP actual (`default-src 'none'`, con
  script y estilo inline) no cambia.

## `report.md`

Agrega la sección "Plan de soluciones": una tabla con ID, acción, severidad, hallazgos y comando
Fix.

## Evento `progress` → `schemas/live-events.schema.json`

Propiedades nuevas, opcionales (los consumidores existentes las ignoran):

| Campo | Tipo | Regla |
|-------|------|-------|
| `percent` | integer 0-100 | monótono dentro de un `scan_id`; 100 solo en el último `progress` emitido junto a `scan_finished` |
| `eta_ms` | integer ≥ 0 | ausente mientras no hay estimación (p < 25 % o menos de 3 s) |
| `current_domain` | string | el dominio con más peso pendiente que está corriendo |

## Salida en vivo

- **TUI**:

  ```text
  [██████████████░░░░░░░░] 63%  02:14 elapsed · ~1m20s left · malware
  ```

  Se reduce con terminales angostas, pero siempre muestra el porcentaje.
- **Texto plano** (cada 5 s, sin caracteres de dibujo):

  ```text
  progreso: 63% · 6/10 áreas · 30 hallazgos · 00:02:14 · ~1m20s restantes
  ```

  Los mensajes del binario siguen en español (constitución, Idioma).
