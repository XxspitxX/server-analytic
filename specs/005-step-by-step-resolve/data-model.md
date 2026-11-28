# Data Model: Resolución guiada paso a paso

## StepItem (paso de la sesión), en `internal/apply/steps.go`

| Campo | Tipo | Regla |
|-------|------|-------|
| `index` | int | 1..N |
| `kind` | enum | `run` (acción tipada de Apply), `manual` (comando de texto de la guía) o `info` (paso de guía sin comando) |
| `description` | string | Qué hace (en español, de la acción o de la plantilla) |
| `why` | string | Nota del paso o riesgo de la solución (opcional) |
| `command` | string | Texto a mostrar: el `argv` unido para `run`, el comando de la plantilla para `manual`, vacío para `info`. En el paso `run` de cuarentena: `move to quarantine: <ruta> …` (no es un comando de shell) |
| `argv` | []string | Solo en `run` de paquetes: el `argv` exacto, con el binario en ruta absoluta. Vacío en la cuarentena (se hace en Go: `runQuarantine`) |
| `internal` | bool | `true` solo en la cuarentena: el paso se ejecuta en Go y su comando se muestra sin `$` |
| `warning` | string | Advertencia de impacto (opcional). Sale de `impactWarnings(fx)` y se adjunta también al paso que pasó a `manual` cuando Apply está deshabilitado |
| `status` | enum | `pending` → `done` \| `done_manually` \| `skipped` \| `failed` |
| `previous` | string | Estado en la sesión anterior, si existe |

Reglas:

- Un paso `run` solo existe si la acción es aplicable y está habilitada en este host (R6). Si no:
  - un paso de paquete se degrada a `manual`, con el `argv` unido como comando; la fusión sigue
    ocultando el paso de guía equivalente;
  - en la cuarentena (que se hace en Go, sin comando) no hay paso de acción, y queda el paso
    `mv`/`Move-Item` de la guía como `manual`.
- Un paso `manual` NUNCA se ejecuta desde la herramienta (constitución III).
- Fusión (research R2): un paso de guía equivalente a un paso `run` no se muestra.

## Sesión (`Session.RunSteps`)

| Campo | Regla |
|-------|-------|
| `fix` | La solución (ID, acción, objetivo y fingerprints) |
| `steps` | `[]StepItem`, en orden |
| `confirmed` | Si el ID se confirmó al iniciar (o ya se confirmó en la vista `fix`) |
| `outcome` | `completed` \| `stopped` \| `interrupted` \| `cancelled` \| `refused` |

Transiciones:

```text
start → Steps (N) (vista previa, S3) → (ID escrito o ya confirmado en la vista) → step 1 … step N → verify → rescan → completed
start → (ID distinto) → cancelled
any step → q → stopped        any step → SIGINT → interrupted
run step → (exit ≠ 0) → failed → retry | manual | skip | stop
```

## Registro: `ApplyAttempt`, extendido (`<data-dir>/fixes/actions.ndjson`)

Campos nuevos:

- `mode` (`"apply"` o `"steps"`; las líneas viejas sin campo se leen como `"apply"`);
- en cada elemento de `steps[]`: `kind`, `status`, `description` y `command`.

`outcome` admite además `completed`, `stopped` e `interrupted`.
