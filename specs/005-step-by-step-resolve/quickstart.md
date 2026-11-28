# Quickstart: validar la resolución paso a paso

Contrato: [contracts/cli-steps.md](contracts/cli-steps.md).

## 1. Armado de pasos y fusión (R2)

```bash
go test ./internal/apply/ -run TestBuildSteps
```

**Esperado**, con las plantillas reales de cada familia:

- **upgrade aplicable en debian**: `apt-get update` y `apt-get install --only-upgrade` como pasos
  `run`. La guía no los repite; sus pasos restantes (reiniciar servicios) quedan `manual` o
  `info`.
- **cuarentena**: 1 paso `run` "Mover N archivos a cuarentena". `chmod 000` y `grep/lsof` quedan
  `manual`; el aviso "NO lo ejecute" queda `info`.
- **Sin Apply** (`no-apply`) o familia no verificada: no hay pasos `run`.
  - En los paquetes, sus comandos aparecen como `manual` y la guía no los repite.
  - En la cuarentena queda el `mv` de la guía como `manual`.

## 2. Diálogo con entrada simulada (US1, US3)

```bash
go test ./internal/apply/ -run 'TestStepSession'
```

Casos:

| Caso | Esperado |
|------|----------|
| Vista previa | `Steps (N):` aparece antes de `Type FIX-… to start` (también con la confirmación ya hecha en la vista) |
| ID incorrecto | `cancelled`, nada ejecutado |
| `r` + `y` | El paso se ejecuta (executor simulado) |
| `r` + otra tecla | No se ejecuta |
| Enter solo | Repite el prompt |
| `m` | Se llama al lanzador de shell simulado, sin argumentos ni entrada; `y` marca `done_manually` |
| `s` | `skipped` |
| `q` | `stopped`, sin verificación |
| Paso fallido | Ofrece retry / m / s / q; `retry` pide otra vez `y` |
| Contexto cancelado | `interrupted` |
| Sin lectura pendiente | Mientras corren la shell o el executor, no hay ningún `Read` en curso |
| Registro | Cada paso con `kind` y `status`; resumen final = registro |
| Sesión anterior | Muestra `(previous session: …)` |

## 3. De punta a punta en un contenedor (SC-001…SC-005)

```bash
go test -tags integration ./tests/integration -run TestStepByStep
```

En Debian 12, con EICAR sembrado, sobre la solución de cuarentena, con `script(1)` alimentando
la entrada con pausas: 7 s antes de la primera respuesta (la consulta de color de la terminal de
Bubble Tea/termenv, en el `init` del binario, lee la entrada hasta 5 s por byte) y 2 s entre
respuestas. Como la sesión no lee de más, el `exit` queda en la terminal para la shell:

1. ID correcto;
2. paso 1, informativo → `c`;
3. paso 2, `chmod` → `m`, con `SHELL=/bin/sh` y entrada `exit` → `y`;
4. paso 3, cuarentena (ocupa el lugar del `mv` de la guía) → `r` + `y`;
5. paso 4, `grep/lsof` → `s`.

**Esperado**: `Resolved 1 of 1 findings`, el EICAR en cuarentena y un registro con
`mode: steps`, `outcome: completed` y los 4 estados.

Segundo caso: `q` en el primer paso → `stopped` y el EICAR sigue presente.

## 4. Puntos de entrada (US4)

- `fix <ID> --steps` (escenario 3);
- tecla `r` en el detalle de `fix` (`internal/ui/fixui`: la confirmación devuelve
  `ApplyRequest{Mode: "steps"}`);
- enlace "Resolver" (abre `fix <ID> --wait`, desde donde `r` está disponible);
- `run.sh fix <ID> --steps`.
